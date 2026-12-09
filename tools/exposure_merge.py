#!/usr/bin/env python3
"""Merge per-shard exposure artifacts into results/exposure/exposure.json + exposure.csv + summary.

Usage: exposure_merge.py SHARD_JSON_OR_DIR [...]
Later files win for the same (ecosystem, name) unless they were skipped/failed and an earlier one wasn't.
"""
import csv, datetime, glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUTDIR = os.path.join(ROOT, "results", "exposure")
FAMS = ["RSA", "ECDSA", "ECDH", "EdDSA", "X25519", "DH", "DSA", "ECC (unspecified)"]
KEM = {"RSA", "ECDH", "X25519", "DH", "ECC (unspecified)"}
SIG = {"RSA", "ECDSA", "EdDSA", "DSA", "ECC (unspecified)"}
PATH = {
    "key_establishment": "ML-KEM-1024 (FIPS 203); in TLS 1.3 the pure MLKEM1024 group or the hybrid "
                         "SecP384r1MLKEM1024 during transition",
    "signatures": "ML-DSA-87 (FIPS 204) for general signatures, certificates and JOSE/SSH keys",
    "firmware_software_signing": "LMS or XMSS (NIST SP 800-208, stateful hash-based) for firmware/software "
                                 "signing; ML-DSA-87 also allowed",
}
ECO_ORDER = ["pypi", "maven", "go", "npm", "crates"]
EVIDENCE_LEVEL = {"pypi": "source (sonar-cryptography, pyca/cryptography rules) + dependency + key/cert material",
                  "maven": "source (sonar-cryptography, JCA + BouncyCastle rules) + dependency + key/cert material",
                  "go": "import level (go list) + key/cert material",
                  "npm": "dependency level (deps.dev) + key/cert material",
                  "crates": "dependency level (deps.dev + crates.io) + key/cert material"}

METHODOLOGY = """\
Method. For each ecosystem the top 100 packages of a public popularity list were taken (sources and snapshot
dates in `lists`). The latest release of each package was downloaded as a released artifact (PyPI sdist, else
wheel; npm tarball; .crate; Maven -sources.jar plus binary jar; Go module zip from proxy.golang.org), never a git
history, and scanned on GitHub Actions with existing tools only:
(1) source level: PQCA/CBOMkit sonar-cryptography rules via the CBOMkit-action container (Python: pyca/cryptography
API; Java: JCA and the BouncyCastle light-weight API). The standalone library does not ship Go rules, and there are
no JavaScript or Rust rules;
(2) import level for Go: `go list -e` import graph of the module's own packages, matched against crypto/rsa,
crypto/ecdsa, crypto/ecdh, crypto/ed25519, crypto/dsa, crypto/elliptic, x/crypto/ssh, JOSE/JWT libraries, etc.;
(3) dependency level for every ecosystem except Go: deps.dev resolved dependency graph (direct and transitive),
matched against a fixed list of well-known classical public-key libraries (tools/exposure/indicators.json);
(4) key/certificate material in the released artifact: cbomkit-theia `dir` (certificates, PEM keys, OpenSSL
configs). Findings are grouped into algorithm families RSA, ECDSA, ECDH, EdDSA, X25519, DH, DSA and
"ECC (unspecified)" (an elliptic-curve key or curve whose use, signature or key agreement, the tool did not record).
Protocol stacks (TLS, SSH, X.509, JOSE, OpenPGP) are recorded separately because they imply classical public-key
use without naming one algorithm.
"""
LIMITATIONS = [
    "Inventory of standard algorithm usage, not vulnerability research. Using RSA or ECDSA today is normal; it is "
    "'quantum-vulnerable' only in the sense that a future cryptographically relevant quantum computer could break it.",
    "Static analysis has false positives and false negatives. sonar-cryptography only recognises the libraries it "
    "has rules for (pyca/cryptography; JCA/BouncyCastle); Python code using pycryptodome, PyNaCl, paramiko or ssl, "
    "or Java code using other providers, is not seen at source level (the dependency level partly covers this).",
    "Dependency-level evidence (npm, crates.io, and the dependency column elsewhere) shows that a package depends "
    "on a library that provides classical public-key crypto, not that the package calls it. Transitive "
    "dependencies are weaker evidence still. Built-in platform crypto (Node.js `crypto`, Python `ssl`, Rust std has "
    "none) is invisible at this level.",
    "Go import-level evidence considers only the build configuration of the CI runner (linux/amd64, default tags); "
    "files behind other build tags are not seen. Importing crypto/x509 or crypto/tls is recorded as a protocol, "
    "not a family.",
    "Test, example and documentation files are included in the scans; each finding is counted as test or "
    "non-test by path heuristics (`non_test`), which are imperfect.",
    "Key/certificate material in test fixtures is common and expected. Private keys outside test-like paths are "
    "counted but their paths are withheld (hashed) pending private review; see DISCLOSURE.md.",
    "Some packages are cryptography libraries themselves (e.g. cryptography, golang.org/x/crypto, rustls); for them "
    "findings describe what they implement or offer, not what an application uses.",
    "Lists rank by different popularity metrics per ecosystem (downloads vs dependents), so ecosystems are not "
    "directly comparable; many top packages are build/test tooling with no reason to use public-key crypto.",
    "Scans have per-package time limits; packages whose scan timed out or failed are marked in `status` and "
    "excluded from the denominators of the headline shares.",
]


def load(paths):
    files = []
    for p in paths:
        files += sorted(glob.glob(os.path.join(p, "**", "shard-*.json"), recursive=True)) if os.path.isdir(p) else [p]
    shards, pk = [], {}
    for f in files:
        d = json.load(open(f))
        shards.append({k: d.get(k) for k in ("shard", "started", "seconds", "cbomkit_image", "cbomkit_image_digest",
                                             "theia_version", "go_version")})
        for r in d["packages"]:
            key = (r["ecosystem"], r["name"])
            old = pk.get(key)
            bad = r.get("skipped") or not r.get("version")
            if old is None or not bad or (old.get("skipped") or not old.get("version")):
                pk[key] = r
    return shards, pk


def condense(r):
    eco = r["ecosystem"]
    ev = r.get("evidence", {})
    sc = r.get("scanners", {})
    out = {"ecosystem": eco, "name": r["name"], "version": r.get("version"), "rank": r["rank"],
           "artifact": r.get("artifact"), "evidence_level": EVIDENCE_LEVEL[eco]}
    tools = {}
    for k, v in sc.items():
        t = {"tool": v.get("tool"), "status": v.get("status")}
        for extra in ("image", "version", "language", "source_files", "seconds", "packages", "direct", "indirect"):
            if v.get(extra) is not None:
                t[extra] = v[extra]
        tools[k] = t
    out["tools"] = tools
    status = "ok"
    if r.get("skipped"):
        status = "skipped"
    elif not r.get("version"):
        status = "fetch_failed"
    elif eco in ("pypi", "maven") and sc.get("sonar", {}).get("status") in ("timeout", "error"):
        status = "source_scan_" + sc["sonar"]["status"]
    elif eco == "go" and sc.get("go_list", {}).get("status") != "ok":
        status = "import_scan_failed"
    out["status"] = status
    if r.get("errors"):
        out["errors"] = r["errors"]

    fam_src, fam_mat, prot = {}, {}, set()
    pqc = set()
    if "source" in ev:
        for f, v in ev["source"]["families"].items():
            fam_src[f] = {"count": v["count"], "non_test": v["non_test"], "files": v["files"], "names": v["names"]}
        pqc.update(ev["source"].get("pqc", []))
    if "import" in ev:
        imp = ev["import"]
        tab = json.load(open(os.path.join(HERE, "exposure", "indicators.json")))["go"]
        for k, v in imp["imports"].items():
            for f in tab[k].get("families", []):
                e = fam_src.setdefault(f, {"importing_packages": [], "via": []})
                e["via"].append(k)
                for p in v["packages"]:
                    if p not in e["importing_packages"] and len(e["importing_packages"]) < 4:
                        e["importing_packages"].append(p)
        prot.update(imp["protocols"])
        out["go_test_only_imports"] = imp.get("test_only_imports", [])
    if "material" in ev:
        for f, v in ev["material"]["families"].items():
            fam_mat[f] = {"count": v["count"], "non_test": v["non_test"], "kinds": v["kinds"], "files": v["files"]}
        pqc.update(ev["material"].get("pqc", []))
    dep = ev.get("dependency")
    if dep:
        out["dependency_level"] = dep
        prot.update(dep["direct"]["protocols"])
    out["source_or_import_level"] = fam_src
    out["key_cert_material"] = fam_mat
    if r.get("private_key_non_test_paths_withheld"):
        out["private_keys_non_test_paths_withheld"] = r["private_key_non_test_paths_withheld"]
    out["pqc_seen"] = sorted(pqc)

    direct_f = set(fam_src) | (set(dep["direct"]["families"]) if dep else set())
    trans_f = set(dep["transitive"]["families"]) if dep else set()
    out["families_any_evidence"] = sorted(direct_f | set(fam_mat), key=FAMS.index)
    out["families_code_or_direct_dep"] = sorted(direct_f, key=FAMS.index)
    out["families_transitive_only"] = sorted(trans_f - direct_f - set(fam_mat), key=FAMS.index)
    out["protocols"] = sorted(prot)
    path = {}
    if direct_f & KEM or {"TLS", "SSH", "OpenPGP", "Noise"} & prot:
        path["key_establishment"] = PATH["key_establishment"]
    if direct_f & SIG or {"TLS", "SSH", "X.509", "JOSE", "OpenPGP"} & prot:
        path["signatures"] = PATH["signatures"]
    out["cnsa2_replacement_path"] = path
    return out


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    spec = json.load(open(os.path.join(HERE, "exposure", "packages.json")))
    shards, pk = load(sys.argv[1:])
    rows = [condense(r) for r in pk.values()]
    rows.sort(key=lambda r: (ECO_ORDER.index(r["ecosystem"]), r["rank"]))
    summary = {}
    for eco in ECO_ORDER:
        rs = [r for r in rows if r["ecosystem"] == eco]
        ok = [r for r in rs if r["status"] == "ok"]
        s = {"listed": len([1 for v in spec["shards"].values() for p in v if p["eco"] == eco]),
             "scanned_ok": len(ok), "not_ok": {}, "evidence_level": EVIDENCE_LEVEL[eco]}
        for r in rs:
            if r["status"] != "ok":
                s["not_ok"][r["status"]] = s["not_ok"].get(r["status"], 0) + 1
        n = len(ok) or 1

        def share(pred):
            k = sum(1 for r in ok if pred(r))
            return {"n": k, "pct": round(100 * k / n, 1)}
        s["any_classical_pk_code_or_direct_dep"] = share(lambda r: r["families_code_or_direct_dep"])
        s["any_classical_pk_incl_protocols"] = share(lambda r: r["families_code_or_direct_dep"] or r["protocols"])
        s["any_classical_pk_incl_transitive"] = share(lambda r: r["families_code_or_direct_dep"] or r["protocols"]
                                                      or r["families_transitive_only"])
        s["key_cert_material"] = share(lambda r: r["key_cert_material"])
        s["by_family_code_or_direct_dep"] = {f: share(lambda r, f=f: f in r["families_code_or_direct_dep"])
                                             for f in FAMS}
        s["by_family_transitive_only"] = {f: share(lambda r, f=f: f in r["families_transitive_only"]) for f in FAMS}
        s["by_protocol"] = {p: share(lambda r, p=p: p in r["protocols"])
                            for p in ("TLS", "SSH", "X.509", "JOSE", "OpenPGP")}
        if eco in ("pypi", "maven"):
            s["source_level_hit"] = share(lambda r: any("count" in v for v in r["source_or_import_level"].values()))
            s["no_supported_source_files"] = sum(1 for r in ok if r["tools"].get("sonar", {}).get("status")
                                                 == "no_supported_source_files")
        s["pqc_seen"] = share(lambda r: r["pqc_seen"])
        summary[eco] = s
    tools = {
        "sonar-cryptography": {"via": "CBOMkit-action container (cbomkit/cbomkit-action), standalone sonar-cryptography library",
                               "image": sorted({x["cbomkit_image"] for x in shards if x.get("cbomkit_image")}),
                               "digest": sorted({x["cbomkit_image_digest"] for x in shards if x.get("cbomkit_image_digest")})},
        "cbomkit-theia": sorted({x["theia_version"] for x in shards if x.get("theia_version")}),
        "go": sorted({x["go_version"] for x in shards if x.get("go_version")}),
        "deps.dev": "API v3 :dependencies (resolved graph, queried at scan time)",
    }
    doc = {"title": "Open-source post-quantum exposure map (CNSA 2.0 readiness lab)",
           "generated": datetime.date.today().isoformat(),
           "scan_dates": sorted({(x.get("started") or "")[:10] for x in shards}),
           "lists": {k: {kk: vv for kk, vv in v.items() if kk != "dependents"} for k, v in spec["lists"].items()},
           "tools": tools, "methodology": METHODOLOGY, "limitations": LIMITATIONS,
           "cnsa2_replacement_paths": PATH, "families": FAMS, "summary": summary, "shards": shards,
           "packages": rows}
    os.makedirs(OUTDIR, exist_ok=True)
    json.dump(doc, open(os.path.join(OUTDIR, "exposure.json"), "w"), indent=1)
    with open(os.path.join(OUTDIR, "exposure.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ecosystem", "rank", "name", "version", "status", "evidence_level"] +
                   [f"{x}" for x in FAMS] + ["protocols", "families_transitive_only", "key_cert_material",
                                            "pqc_seen", "cnsa2_replacement_path", "tools"])
        for r in rows:
            cells = []
            for fm in FAMS:
                v = r["source_or_import_level"].get(fm)
                tag = []
                if v is not None:
                    tag.append(f"src:{v['count']}({v['non_test']} non-test)" if "count" in v else "import")
                dep = r.get("dependency_level")
                if dep and fm in dep["direct"]["families"]:
                    tag.append("dep:" + "+".join(l for l in dep["direct"]["libs"]))
                cells.append("; ".join(tag))
            w.writerow([r["ecosystem"], r["rank"], r["name"], r["version"], r["status"], r["evidence_level"]] + cells +
                       ["|".join(r["protocols"]), "|".join(r["families_transitive_only"]),
                        "|".join(f"{k}:{v['count']}" for k, v in r["key_cert_material"].items()),
                        "|".join(r["pqc_seen"]),
                        "|".join(r["cnsa2_replacement_path"]),
                        "|".join(f"{k}={v.get('status')}" for k, v in r["tools"].items())])
    print(json.dumps({e: {k: summary[e][k] for k in ("scanned_ok", "not_ok", "any_classical_pk_code_or_direct_dep",
                                                      "any_classical_pk_incl_protocols")} for e in summary}, indent=1))


if __name__ == "__main__":
    main()
