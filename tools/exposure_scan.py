#!/usr/bin/env python3
"""Scan one shard of packages for classical (quantum-vulnerable) public-key cryptography.

Runs inside GitHub Actions (.github/workflows/exposure.yml), not locally.  Reuses existing tools only:
  * sonar-cryptography via the CBOMkit-action container (source level; Python = pyca/cryptography,
    Java = JCA + BouncyCastle light-weight API)
  * cbomkit-theia `dir` (certificates, PEM keys, OpenSSL configs found in the released artifact)
  * `go list` (import level, Go modules; the standalone sonar-cryptography library ships without Go)
  * deps.dev resolved dependency graph (dependency level, all ecosystems except Go)
This script only fetches artifacts, invokes those tools and summarises their CycloneDX output.

Usage: exposure_scan.py --shard pypi-1[@START-END] --out DIR
Environment: CBOMKIT_IMAGE (container ref), THEIA_BIN (path), THEIA_VERSION, SONAR_TIMEOUT, JOB_BUDGET
"""
import argparse, concurrent.futures as cf, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, time
import urllib.parse, urllib.request, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
UA = "exposure-map-script/0.1 (open-source research; python-urllib)"
INDICATORS = json.load(open(os.path.join(HERE, "exposure", "indicators.json")))
DEPSDEV_SYS = {"pypi": "pypi", "npm": "npm", "crates": "cargo", "maven": "maven", "go": "go"}
IND_KEY = {"pypi": "pypi", "npm": "npm", "crates": "cargo", "maven": "maven", "go": "go"}
TESTISH = re.compile(r"(^|/)(tests?|testing|testdata|test_data|spec|specs|__tests__|fixtures?|examples?|"
                     r"samples?|docs?|benchmarks?|bench|demo)(/|$)|(^|/)test_[^/]*\.py$|_test\.(go|py)$|"
                     r"(^|/)[^/]*Test[s]?\.java$|\.test\.[jt]s$", re.I)
CLASSICAL = ["RSA", "ECDSA", "ECDH", "EdDSA", "X25519", "DH", "DSA", "ECC (unspecified)"]
T0 = time.time()


def http(url, raw=False, tries=3, accept="application/json"):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read()
            return data if raw else json.loads(data)
        except urllib.error.HTTPError as e:
            if e.code in (404, 410) or i == tries - 1:
                raise
            if e.code == 429:
                time.sleep(min(60, int(e.headers.get("Retry-After") or 20)))
        except Exception:
            if i == tries - 1:
                raise
        time.sleep(3 * (i + 1))


# ---------------------------------------------------------------- classification
def classify(name, primitive=None):
    n = (name or "").upper()
    if re.search(r"ML-?KEM|KYBER|ML-?DSA|DILITHIUM|SLH-?DSA|SPHINCS|\bLMS\b|XMSS|\bHSS\b|FALCON|FN-?DSA|MLKEM|NTRU|FRODO|MCELIECE|\bHQC\b|\bBIKE\b", n):
        return "PQC"
    if "ECDSA" in n:
        return "ECDSA"
    if re.search(r"ECDH|ECMQV|ECIES", n):
        return "ECDH"
    if re.search(r"ED25519|ED448|EDDSA", n):
        return "EdDSA"
    if re.search(r"X25519|X448|CURVE25519", n):
        return "X25519"
    if re.search(r"RSA|OAEP|RSASSA|PKCS1", n):
        return "RSA"
    if re.search(r"(^|[^A-Z])DSA([^A-Z]|$)|WITHDSA", n):
        return "DSA"
    if re.search(r"(^|[^A-Z])(DH|DHE|FFDH|FFDHE\d*)([^A-Z]|$)|DIFFIE", n):
        return "DH"
    if re.search(r"(^|[^A-Z])EC([^A-Z]|$)|SECP\d|SECT\d|P-?(192|224|256|384|521)([^0-9]|$)|PRIME256|BRAINPOOL", n):
        p = (primitive or "").lower()
        if p == "signature":
            return "ECDSA"
        if p in ("key-agree", "keyagree"):
            return "ECDH"
        return "ECC (unspecified)"
    return None


def relpath(loc, root):
    loc = (loc or "").replace("\\", "/")
    for pre in (root.rstrip("/") + "/", "/ws/", "/github/workspace/"):
        if loc.startswith(pre):
            return loc[len(pre):]
    return loc.lstrip("/")


def summarize_cbom(bom, root, source):
    """CycloneDX CBOM -> {family: {count, non_test, files:[..], kinds:{..}}} + pqc + private-key paths."""
    comps, byref = [], {}

    def walk(cs):
        for c in cs or []:
            comps.append(c)
            if c.get("bom-ref"):
                byref[c["bom-ref"]] = c
            walk(c.get("components"))
    walk(bom.get("components"))
    fam, pqc, withheld = {}, set(), []
    for c in comps:
        cp = c.get("cryptoProperties") or {}
        at = cp.get("assetType")
        if at not in ("algorithm", "related-crypto-material", "certificate"):
            continue
        prim = (cp.get("algorithmProperties") or {}).get("primitive")
        name = c.get("name") or ""
        kind = "algorithm"
        if at == "related-crypto-material":
            rt = (cp.get("relatedCryptoMaterialProperties") or {}).get("type") or "unknown"
            if rt not in ("private-key", "public-key", "key"):
                continue  # tokens, passwords, generic secrets are out of scope and never published
            kind = rt
            ref = (cp.get("relatedCryptoMaterialProperties") or {}).get("algorithmRef")
            if ref and ref in byref:
                name = byref[ref].get("name") or name
        elif at == "certificate":
            kind = "certificate"
            cert = cp.get("certificateProperties") or {}
            ref = cert.get("signatureAlgorithmRef") or cert.get("subjectPublicKeyRef")
            if ref and ref in byref:
                name = byref[ref].get("name") or name
        f = classify(name, prim)
        if f is None:
            continue
        if f == "PQC":
            pqc.add(name)
            continue
        occ = ((c.get("evidence") or {}).get("occurrences")) or [{}]
        e = fam.setdefault(f, {"count": 0, "non_test": 0, "files": [], "kinds": {}, "names": []})
        for o in occ:
            p = relpath(o.get("location"), root)
            test = bool(TESTISH.search(p)) if p else False
            e["count"] += 1
            e["non_test"] += 0 if test else 1
            e["kinds"][kind] = e["kinds"].get(kind, 0) + 1
            if kind == "private-key" and p and not test:
                withheld.append(p)
                p = "[withheld:" + hashlib.sha256(p.encode()).hexdigest()[:12] + "]"
            if p and p not in e["files"] and len(e["files"]) < 5:
                e["files"].append(p)
        if name and name not in e["names"] and len(e["names"]) < 8:
            e["names"].append(name)
    return {"source": source, "families": fam, "pqc": sorted(pqc), "components": len(comps)}, withheld


# ---------------------------------------------------------------- fetch
def unpack(blob, fname, dest):
    os.makedirs(dest, exist_ok=True)
    bio = io.BytesIO(blob)
    if fname.endswith((".zip", ".whl", ".jar")):
        with zipfile.ZipFile(bio) as z:
            for m in z.infolist():
                p = os.path.normpath(m.filename)
                if p.startswith("..") or os.path.isabs(p):
                    continue
                z.extract(m, dest)
    else:
        with tarfile.open(fileobj=bio, mode="r:*") as t:
            t.extractall(dest, filter="data")


def go_escape(path):
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)


MAVEN_HOSTS = ("https://maven-central.storage-download.googleapis.com/maven2", "https://repo1.maven.org/maven2")
PRERELEASE = re.compile(r"(alpha|beta|rc|cr|snap|milestone|preview|pre|dev|ea|incubat)[-.]?\d*|[.-]m\d+$|-b\d+$", re.I)


def maven_resolve(g, a, v=None, depth=0):
    """-> (base_url, artifactId, version, relocated_to). Google's Central mirror first (repo1 rate-limits CI)."""
    for host in MAVEN_HOSTS:
        base = f"{host}/{g.replace('.', '/')}/{a}"
        try:
            meta = http(base + "/maven-metadata.xml", raw=True).decode()
            break
        except Exception:
            if host == MAVEN_HOSTS[-1]:
                raise
    if not v:
        allv = re.findall(r"<version>([^<]+)</version>", meta)
        stable = [x for x in allv if not PRERELEASE.search(x) and not re.match(r"^\d{8}", x)]
        m = re.search(r"<release>([^<]+)</release>", meta) or re.search(r"<latest>([^<]+)</latest>", meta)
        v = stable[-1] if stable else m.group(1)  # metadata lists versions in deploy order
    try:
        pom = http(f"{base}/{v}/{a}-{v}.pom", raw=True, accept="*/*").decode(errors="replace")
    except Exception:
        pom = ""
    rel = re.search(r"<relocation>(.*?)</relocation>", pom, re.S)
    if rel and depth < 2:
        f = lambda t: (re.search(rf"<{t}>([^<]+)</{t}>", rel.group(1)) or [None, None])[1]
        g2, a2, v2 = f("groupId") or g, f("artifactId") or a, f("version")
        b, a3, v3, _ = maven_resolve(g2, a2, v2, depth + 1)
        return b, a3, v3, f"{g2}:{a2}:{v3}"
    if re.search(r"<packaging>\s*pom\s*</packaging>", pom):
        raise RuntimeError(f"pom-only artifact (BOM/aggregator, no code) {g}:{a}:{v}")
    return base, a, v, None


def fetch(eco, name, dest):
    """Return dict(version, url, sha256, size, kind, direct_deps?) and unpack sources into dest."""
    info = {}
    if eco == "pypi":
        d = http(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        v = d["info"]["version"]
        files = d.get("urls") or []
        sd = [f for f in files if f["packagetype"] == "sdist"]
        wh = [f for f in files if f["packagetype"] == "bdist_wheel"]
        pure = [f for f in wh if f["filename"].endswith("-none-any.whl")]
        pick = (sd or pure or wh or [None])[0]
        if not pick:
            raise RuntimeError("no files for latest release")
        info.update(version=v, url=pick["url"], kind=pick["packagetype"], filename=pick["filename"])
        rd = [r for r in (d["info"].get("requires_dist") or []) if "extra ==" not in r.replace('"', "'").replace("extra==", "extra ==")]
        info["direct_deps"] = sorted({re.split(r"[\s;<>=!~\[(]", r.strip(), 1)[0].lower().replace("_", "-") for r in rd})
    elif eco == "npm":
        d = http(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/latest")
        info.update(version=d["version"], url=d["dist"]["tarball"], kind="npm-tarball",
                    filename=os.path.basename(d["dist"]["tarball"]),
                    direct_deps=sorted((d.get("dependencies") or {}).keys()))
    elif eco == "crates":
        d = http(f"https://crates.io/api/v1/crates/{name}")
        v = d["crate"].get("max_stable_version") or d["crate"]["max_version"]
        info.update(version=v, url=f"https://static.crates.io/crates/{name}/{name}-{v}.crate", kind="crate",
                    filename=f"{name}-{v}.crate")
        try:
            dd = http(f"https://crates.io/api/v1/crates/{name}/{v}/dependencies")
            info["direct_deps"] = sorted({x["crate_id"] for x in dd["dependencies"] if x["kind"] == "normal"})
        except Exception:
            pass
    elif eco == "maven":
        g, a = name.split(":")
        base, a, v, reloc = maven_resolve(g, a)
        info["version_rule"] = "last non-prerelease version in maven-metadata.xml; <relocation> followed"
        if reloc:
            info["relocated_to"] = reloc
        info.update(version=v, url=f"{base}/{v}/{a}-{v}-sources.jar", kind="sources-jar",
                    filename=f"{a}-{v}-sources.jar")
        try:  # binary jar helps symbol resolution of the Java scanner
            blob = http(f"{base}/{v}/{a}-{v}.jar", raw=True, accept="*/*")
            os.makedirs(os.path.join(dest, "_bin"), exist_ok=True)
            open(os.path.join(dest, "_bin", f"{a}-{v}.jar"), "wb").write(blob)
            info["binary_jar"] = True
        except Exception:
            info["binary_jar"] = False
    elif eco == "go":
        esc = go_escape(name)
        d = http(f"https://proxy.golang.org/{esc}/@latest")
        v = d["Version"]
        info.update(version=v, url=f"https://proxy.golang.org/{esc}/@v/{go_escape(v)}.zip", kind="module-zip",
                    filename=f"{v}.zip")
    blob = http(info["url"], raw=True, accept="*/*")
    info["sha256"] = hashlib.sha256(blob).hexdigest()
    info["size"] = len(blob)
    fn = info["filename"]
    if eco == "crates":
        fn += ".tar.gz"
    if eco == "maven":
        # lay the sources out as a Maven module (pom.xml + src/main/java), the layout the Java indexer expects
        unpack(blob, fn, os.path.join(dest, "src", "src", "main", "java"))
        try:
            pom = http(info["url"].replace("-sources.jar", ".pom"), raw=True, accept="*/*")
            open(os.path.join(dest, "src", "pom.xml"), "wb").write(pom)
        except Exception:
            pass
    else:
        unpack(blob, fn, os.path.join(dest, "src"))
    return info


# ---------------------------------------------------------------- scanners
def run(cmd, timeout, **kw):
    t = time.time()
    hard = T0 + float(os.environ.get("HARD_DEADLINE", "1140"))
    timeout = max(5, min(timeout, hard - t))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
        return p.returncode, p.stdout, p.stderr, round(time.time() - t, 1)
    except subprocess.TimeoutExpired as e:
        return "timeout", (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "", round(time.time() - t, 1)


def count_ext(root, exts):
    n = 0
    for dp, _, fs in os.walk(root):
        n += sum(1 for f in fs if f.endswith(exts))
    return n


def sonar(eco, pkgdir, tag):
    lang = {"pypi": "python", "maven": "java"}[eco]
    src = os.path.join(pkgdir, "src")
    nfiles = count_ext(src, (".py",) if lang == "python" else (".java",))
    res = {"tool": "sonar-cryptography (CBOMkit-action container)", "image": os.environ.get("CBOMKIT_IMAGE"),
           "language": lang, "source_files": nfiles}
    if nfiles == 0:
        res["status"] = "no_supported_source_files"
        return res, None
    out = os.path.join(pkgdir, "cbom")
    os.makedirs(out, exist_ok=True)
    if os.path.isdir(os.path.join(pkgdir, "_bin")):
        shutil.move(os.path.join(pkgdir, "_bin"), os.path.join(src, "_bin"))
    cmd = ["docker", "run", "--rm", "--name", f"cbk-{tag}", "-v", f"{src}:/ws", "-v", f"{out}:/out",
           "-e", "GITHUB_WORKSPACE=/ws", "-e", "GITHUB_OUTPUT=/out/gh_output", "-e", "CBOMKIT_OUTPUT_DIR=/out",
           "-e", f"CBOMKIT_LANGUAGES={lang}", "-e", "CBOMKIT_GENERATE_MODULE_CBOMS=false",
           "-e", "CBOMKIT_JAVA_REQUIRE_BUILD=false"]
    cp = "/cbomkit-action/CBOMkit-action.jar"
    if os.environ.get("SLF4J_SIMPLE"):  # the action jar ships no SLF4J provider; add one so its log is visible
        cmd += ["-v", f"{os.environ['SLF4J_SIMPLE']}:/extra/slf4j-simple.jar:ro"]
        cp += ":/extra/slf4j-simple.jar"
    cmd += [os.environ["CBOMKIT_IMAGE"], "java", "-Xmx5g", "-Dorg.slf4j.simpleLogger.defaultLogLevel=info",
            "-cp", cp, "org.pqca.Main"]
    rc, so, se, dt = run(cmd, int(os.environ.get("SONAR_TIMEOUT", "300")))
    if rc == "timeout":
        subprocess.run(["docker", "kill", f"cbk-{tag}"], capture_output=True)
    res.update(seconds=dt, exit=rc)
    if os.environ.get("KEEP_LOGS"):
        open(os.path.join(os.path.dirname(os.path.dirname(pkgdir)), f"log-{tag}.txt"), "w").write(so + "\n" + se)
    m = re.findall(r"Found project module '([^']*)' \[(\d+)", so + se)
    if m:
        res["modules_indexed"] = len(m)
        res["files_indexed"] = sum(int(x[1]) for x in m)
    path = os.path.join(out, "cbom.json")
    if rc == 0 and os.path.exists(path):
        bom = json.load(open(path))
        res["status"] = "ok"
        tools = ((bom.get("metadata") or {}).get("tools") or {})
        res["cbom_tools"] = tools.get("components", tools) if isinstance(tools, dict) else tools
        m = re.search(r"[Ss]canned (\d+) files?", so + se)
        if m:
            res["files_scanned_reported"] = int(m.group(1))
        return res, bom
    res["status"] = "timeout" if rc == "timeout" else "error"
    res["log_tail"] = (so + se)[-600:]
    return res, None


def theia(pkgdir):
    src = os.path.join(pkgdir, "src")
    res = {"tool": "cbomkit-theia dir", "version": os.environ.get("THEIA_VERSION"),
           "plugins": "certificates,secrets,opensslconf"}
    rc, so, se, dt = run([os.environ["THEIA_BIN"], "dir", src, "-p", "certificates,secrets,opensslconf",
                          "--log-level", "error"], int(os.environ.get("THEIA_TIMEOUT", "240")))
    res.update(seconds=dt, exit=rc)
    try:
        bom = json.loads(so[so.index("{"):]) if rc == 0 else None
    except Exception:
        bom = None
    res["status"] = "ok" if bom is not None else ("timeout" if rc == "timeout" else "error")
    if bom is None:
        res["log_tail"] = re.sub(r"[A-Za-z0-9+/=]{40,}", "[..]", (se or "")[-400:])
    return res, bom


def match_indicators(eco, names, prefix=False):
    table = INDICATORS[IND_KEY[eco]]
    hits = {}
    for n in names:
        for k, v in table.items():
            if k.startswith("_"):
                continue
            if (n == k) or (prefix and n.startswith(k + "/")) or (eco == "pypi" and n.lower().replace("_", "-") == k):
                hits[k] = v
    return hits


def go_imports(pkgdir):
    src = os.path.join(pkgdir, "src")
    # module zip layout: <module>@<version>/...
    root = src
    for dp, dns, fns in os.walk(src):
        if "go.mod" in fns:
            root = dp
            break
    cmd = ["go", "list", "-e", "-json=ImportPath,Imports,TestImports,XTestImports", "./..."]
    env = dict(os.environ, GOFLAGS="-mod=mod", GOPROXY="off", GOTOOLCHAIN="local", GOWORK="off")
    rc, so, se, dt = run(cmd, 600, cwd=root, env=env)
    if "{" not in so:  # older modules need their dependencies' go.mod files to load: allow the module proxy
        env["GOPROXY"] = "https://proxy.golang.org"
        rc, so, se, dt2 = run(cmd, 600, cwd=root, env=env)
        dt += dt2
    res = {"tool": "go list -e (import level)", "seconds": dt, "exit": rc}
    pk = []
    dec = json.JSONDecoder()
    i = 0
    while True:
        j = so.find("{", i)
        if j < 0:
            break
        try:
            obj, i = dec.raw_decode(so, j)
        except Exception:
            break
        pk.append(obj)
    res["packages"] = len(pk)
    res["status"] = "ok" if pk else "error"
    if not pk:
        res["log_tail"] = se[-500:]
    return res, pk


def depsdev(eco, name, version):
    sysn = DEPSDEV_SYS[eco]
    q = urllib.parse.quote(name, safe="")
    res = {"tool": "deps.dev v3 :dependencies (resolved graph)", "requested_version": version}
    try:
        d = http(f"https://api.deps.dev/v3/systems/{sysn}/packages/{q}/versions/{urllib.parse.quote(version, safe='')}:dependencies")
        res["version"] = version
    except Exception:
        # deps.dev lags for fresh releases: fall back to the newest versions that have a resolved graph
        d = None
        try:
            p = http(f"https://api.deps.dev/v3/systems/{sysn}/packages/{q}")
            vs = sorted(p.get("versions", []), key=lambda x: x.get("publishedAt") or "", reverse=True)
            for x in vs[:30]:
                v2 = x["versionKey"]["version"]
                if v2 == version:
                    continue
                try:
                    d = http(f"https://api.deps.dev/v3/systems/{sysn}/packages/{q}/versions/{urllib.parse.quote(v2, safe='')}:dependencies", tries=1)
                    res["version"] = v2
                    break
                except Exception:
                    continue
        except Exception as e:
            res["status"] = "unavailable: " + str(e)[:120]
            return res, None
        if d is None:
            res["status"] = "unavailable: no resolved graph for recent versions"
            return res, None
    nodes = d.get("nodes") or []
    direct = [n["versionKey"]["name"] for n in nodes if n.get("relation") == "DIRECT"]
    indirect = [n["versionKey"]["name"] for n in nodes if n.get("relation") == "INDIRECT"]
    res.update(status="ok", direct=len(direct), indirect=len(indirect))
    return res, (direct, indirect)


def fam_from_hits(hits):
    fams, prots = set(), set()
    for v in hits.values():
        fams.update(v.get("families", []))
        prots.update(v.get("protocols", []))
    return sorted(fams), sorted(prots)


# ---------------------------------------------------------------- per package
def scan_pkg(p, work, tag, private_out):
    eco, name = p["eco"], p["name"]
    rec = {"ecosystem": eco, "name": name, "rank": p["rank"], "scanners": {}, "evidence": {}, "errors": []}
    if p.get("control"):
        rec["control"] = True
    if time.time() - T0 > float(os.environ.get("JOB_BUDGET", "1260")):
        rec["errors"].append("skipped: job time budget exhausted")
        rec["skipped"] = True
        return rec
    pkgdir = os.path.join(work, tag)
    shutil.rmtree(pkgdir, ignore_errors=True)
    os.makedirs(pkgdir)
    try:
        try:
            info = fetch(eco, name, pkgdir)
        except Exception as e:
            rec["errors"].append(f"fetch failed: {type(e).__name__}: {str(e)[:160]}")
            return rec
        rec["version"] = info["version"]
        rec["artifact"] = {k: info[k] for k in ("url", "kind", "sha256", "size") if k in info}
        withheld = []
        # source level
        if eco in ("pypi", "maven"):
            r, bom = sonar(eco, pkgdir, tag)
            rec["scanners"]["sonar"] = r
            if bom is not None:
                if p.get("control"):  # keep raw source-scanner CBOMs of the positive controls for inspection
                    json.dump(bom, open(os.path.join(os.path.dirname(work), f"cbom-{tag}.json"), "w"))
                s, w = summarize_cbom(bom, "/ws", "sonar-cryptography")
                rec["evidence"]["source"] = s
                withheld += w
        # import level (Go)
        if eco == "go":
            r, pk = go_imports(pkgdir)
            rec["scanners"]["go_list"] = r
            if pk:
                lib, test = {}, {}
                for obj in pk:
                    for imp in obj.get("Imports") or []:
                        for k in match_indicators("go", [imp], prefix=True):
                            lib.setdefault(k, []).append(obj["ImportPath"])
                    for imp in (obj.get("TestImports") or []) + (obj.get("XTestImports") or []):
                        for k in match_indicators("go", [imp], prefix=True):
                            test.setdefault(k, []).append(obj["ImportPath"])
                tab = INDICATORS["go"]
                fams, prots = fam_from_hits({k: tab[k] for k in lib})
                tf, tp = fam_from_hits({k: tab[k] for k in test})
                rec["evidence"]["import"] = {
                    "families": fams, "protocols": prots,
                    "imports": {k: {"count": len(v), "packages": sorted(set(v))[:4]} for k, v in sorted(lib.items())},
                    "test_only_families": sorted(set(tf) - set(fams)),
                    "test_only_imports": sorted(set(test) - set(lib))}
        # key / cert material
        r, bom = theia(pkgdir)
        rec["scanners"]["theia"] = r
        if bom is not None:
            s, w = summarize_cbom(bom, os.path.join(pkgdir, "src"), "cbomkit-theia")
            rec["evidence"]["material"] = s
            withheld += w
        # dependency level
        if eco != "go":
            r, dd = depsdev(eco, name, info["version"])
            rec["scanners"]["depsdev"] = r
            if dd:
                dh = match_indicators(eco, dd[0])
                ih = match_indicators(eco, dd[1])
                if info.get("direct_deps"):
                    dh.update(match_indicators(eco, info["direct_deps"]))
                f1, p1 = fam_from_hits(dh)
                f2, p2 = fam_from_hits(ih)
                rec["evidence"]["dependency"] = {
                    "direct": {"libs": sorted(dh), "families": f1, "protocols": p1},
                    "transitive": {"libs": sorted(set(ih) - set(dh)), "families": f2, "protocols": p2}}
        if withheld:
            # private keys outside test-like paths: only a count and hashed paths are recorded; reviewed privately
            rec["private_key_non_test_paths_withheld"] = len(withheld)
    except Exception as e:
        rec["errors"].append(f"{type(e).__name__}: {str(e)[:200]}")
    finally:
        shutil.rmtree(pkgdir, ignore_errors=True)
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=3)
    a = ap.parse_args()
    spec = json.load(open(os.path.join(HERE, "exposure", "packages.json")))
    sid, _, rng = a.shard.partition("@")
    pkgs = spec["shards"][sid]
    if "+" in rng or rng.isdigit():  # explicit ranks, e.g. maven-1@10+16
        want = {int(x) for x in rng.split("+")}
        pkgs = [p for p in pkgs if p["rank"] in want]
    elif rng:
        lo, hi = (int(x) for x in rng.split("-"))
        pkgs = [p for p in pkgs if lo <= p["rank"] <= hi]
    work = os.path.abspath(os.path.join(a.out, "_work"))
    os.makedirs(work, exist_ok=True)
    private_out = None
    with cf.ThreadPoolExecutor(a.workers) as ex:
        futs = [ex.submit(scan_pkg, p, work, f"{p['eco']}{p['rank']}", private_out) for p in pkgs]
        recs = [f.result() for f in futs]
    shutil.rmtree(work, ignore_errors=True)
    out = {"shard": a.shard, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(T0)),
           "seconds": round(time.time() - T0), "runner": os.environ.get("RUNNER_OS"),
           "cbomkit_image": os.environ.get("CBOMKIT_IMAGE"), "cbomkit_image_digest": os.environ.get("CBOMKIT_DIGEST"),
           "theia_version": os.environ.get("THEIA_VERSION"), "go_version": os.environ.get("GO_VERSION_STR"),
           "packages": sorted(recs, key=lambda r: r["rank"])}
    fn = os.path.join(a.out, f"shard-{a.shard.replace('@', '_')}.json")
    json.dump(out, open(fn, "w"), indent=1)
    print(fn, "packages:", len(recs), "errors:", sum(1 for r in recs if r["errors"]), "seconds:", out["seconds"])


if __name__ == "__main__":
    main()
