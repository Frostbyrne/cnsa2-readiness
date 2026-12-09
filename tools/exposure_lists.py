#!/usr/bin/env python3
"""Snapshot the public "most depended-on / most downloaded" package lists and cut them into shards.

Writes tools/exposure/packages.json: {"lists": {eco: {source, url, snapshot_date, ...}},
"shards": {shard_id: [{"eco","name","rank"}...]}}.  Versions are resolved later, inside the
Actions job (tools/exposure_scan.py), and recorded in each shard result.

Light (5 HTTP requests); fine to run locally.  Usage: python3 tools/exposure_lists.py [--top 100]
"""
import argparse, datetime, json, os, re, subprocess, urllib.request

UA = "exposure-map-script/0.1 (open-source research; python-urllib)"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "exposure", "packages.json")


def get(url, raw=False):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    return data.decode() if raw else json.loads(data)


CONTROLS = {
    "pypi": ["pyjwt", "paramiko", "pyopenssl", "jwcrypto", "google-auth", "cryptography"],
    "maven": ["com.nimbusds:nimbus-jose-jwt", "com.auth0:java-jwt", "io.jsonwebtoken:jjwt-impl",
              "org.bouncycastle:bcpkix-jdk18on", "com.github.mwiede:jsch", "org.apache.sshd:sshd-common"],
}


def gh_head(repo, branch="main"):
    try:
        return subprocess.check_output(["gh", "api", f"repos/{repo}/commits/{branch}", "--jq", ".sha"],
                                       text=True).strip()
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=100)
    a = ap.parse_args()
    n = a.top
    today = datetime.date.today().isoformat()
    lists, pk = {}, {}

    # PyPI: hugovk/top-pypi-packages (30-day downloads)
    url = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
    d = get(url)
    pk["pypi"] = [r["project"] for r in d["rows"][:n]]
    lists["pypi"] = {"source": "hugovk/top-pypi-packages (PyPI downloads, last 30 days)", "url": url,
                     "list_last_update": d.get("last_update"), "snapshot_date": today, "metric": "downloads_30d"}

    # npm: wooorm/npm-high-impact, topDependent (ordered by number of dependents)
    url = "https://raw.githubusercontent.com/wooorm/npm-high-impact/main/lib/top-dependent.js"
    js = get(url, raw=True)
    pk["npm"] = re.findall(r"'([^']+)'", js)[:n]
    lists["npm"] = {"source": "wooorm/npm-high-impact topDependent (ordered by dependents)", "url": url,
                    "commit": gh_head("wooorm/npm-high-impact"), "snapshot_date": today, "metric": "dependents"}

    # crates.io API sort=downloads (all-time)
    url = f"https://crates.io/api/v1/crates?sort=downloads&per_page={n}"
    d = get(url)
    pk["crates"] = [c["id"] for c in d["crates"][:n]]
    lists["crates"] = {"source": "crates.io API, sort=downloads (all-time)", "url": url,
                       "snapshot_date": today, "metric": "downloads_all_time"}

    # Maven Central and Go: ecosyste.ms packages API, sorted by dependent packages
    for eco, reg in (("maven", "repo1.maven.org"), ("go", "proxy.golang.org")):
        url = (f"https://packages.ecosyste.ms/api/v1/registries/{reg}/packages"
               f"?sort=dependent_packages_count&order=desc&per_page={n}")
        d = get(url)
        pk[eco] = [p["name"] for p in d[:n]]
        lists[eco] = {"source": f"ecosyste.ms packages API, registry {reg}, sorted by dependent_packages_count",
                      "url": url, "snapshot_date": today, "metric": "dependent_packages_count",
                      "dependents": {p["name"]: p.get("dependent_packages_count") for p in d[:n]}}

    shard_size = {"pypi": 20, "maven": 20, "go": 25, "npm": 50, "crates": 50}
    shards = {}
    for eco, names in pk.items():
        k = shard_size[eco]
        for i in range(0, len(names), k):
            shards[f"{eco}-{i // k + 1}"] = [{"eco": eco, "name": nm, "rank": i + j + 1}
                                             for j, nm in enumerate(names[i:i + k])]
    # positive controls (not part of the ranked lists): packages known to use classical public-key crypto
    # through the APIs the source scanner has rules for; used to check that the scanner detects anything at all
    for eco, names in CONTROLS.items():
        shards[f"control-{eco}"] = [{"eco": eco, "name": nm, "rank": 1001 + j, "control": True}
                                    for j, nm in enumerate(names)]
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump({"generated": today, "top": n, "lists": lists, "shards": shards}, f, indent=1)
    print(OUT, {e: len(v) for e, v in pk.items()}, "shards:", " ".join(shards))


if __name__ == "__main__":
    main()
