# Open-source post-quantum exposure map

Generated 2026-12-09 by `tools/exposure_merge.py` from the per-shard artifacts of `.github/workflows/exposure.yml`. Data: [exposure.json](exposure.json) (full records), [exposure.csv](exposure.csv) (one row per package).

**Inventory of standard algorithm usage, not vulnerability research.** Shares are of packages whose scan completed (`ok`).

| ecosystem | evidence | scanned ok | classical PK in code / direct dep | + protocol stacks (TLS, X.509, ...) | + general-purpose crypto dep | + transitive deps | key/cert files shipped |
|---|---|---|---|---|---|---|---|
| pypi | source (sonar-cryptography, pyca/cryptography rules) + dependency + key/cert material | 97/100 | 2 (2.1%) | 7 (7.2%) | 8 (8.2%) | 9 (9.3%) | 10 (10.3%) |
| maven | source (sonar-cryptography, JCA + BouncyCastle rules) + dependency + key/cert material | 98/100 | 2 (2.0%) | 2 (2.0%) | 2 (2.0%) | 2 (2.0%) | 0 (0.0%) |
| go | import level (go list) + key/cert material | 100/100 | 7 (7.0%) | 15 (15.0%) | 15 (15.0%) | 15 (15.0%) | 9 (9.0%) |
| npm | dependency level (deps.dev) + key/cert material | 98/100 | 2 (2.0%) | 2 (2.0%) | 2 (2.0%) | 5 (5.1%) | 0 (0.0%) |
| crates | dependency level (deps.dev + crates.io) + key/cert material | 99/100 | 1 (1.0%) | 1 (1.0%) | 1 (1.0%) | 1 (1.0%) | 0 (0.0%) |

Per family (code or direct dependency): pypi: RSA 2, DH 1; maven: RSA 2; go: RSA 6, ECDSA 3, ECDH 1, EdDSA 4, X25519 1, DH 1, DSA 1, ECC (unspecified) 2; npm: RSA 2, ECDSA 1, DSA 1; crates: RSA 1, ECDSA 1, EdDSA 1

CNSA 2.0 replacement paths: key establishment: ML-KEM-1024 (FIPS 203); in TLS 1.3 the pure MLKEM1024 group or the hybrid SecP384r1MLKEM1024 during transition; signatures: ML-DSA-87 (FIPS 204) for general signatures, certificates and JOSE/SSH keys; firmware software signing: LMS or XMSS (NIST SP 800-208, stateful hash-based) for firmware/software signing; ML-DSA-87 also allowed.

## Lists

- pypi: hugovk/top-pypi-packages (PyPI downloads, last 30 days), snapshot 2026-12-08 (https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json)
- npm: wooorm/npm-high-impact topDependent (ordered by dependents), snapshot 2026-12-08 (https://raw.githubusercontent.com/wooorm/npm-high-impact/main/lib/top-dependent.js)
- crates: crates.io API, sort=downloads (all-time), snapshot 2026-12-08 (https://crates.io/api/v1/crates?sort=downloads&per_page=100)
- maven: ecosyste.ms packages API, registry repo1.maven.org, sorted by dependent_packages_count, snapshot 2026-12-08 (https://packages.ecosyste.ms/api/v1/registries/repo1.maven.org/packages?sort=dependent_packages_count&order=desc&per_page=100)
- go: ecosyste.ms packages API, registry proxy.golang.org, sorted by dependent_packages_count, snapshot 2026-12-08 (https://packages.ecosyste.ms/api/v1/registries/proxy.golang.org/packages?sort=dependent_packages_count&order=desc&per_page=100)

## Method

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

## Positive controls

Source-level detection on known users of classical PK crypto: 7/12 (see `positive_controls` in exposure.json). Source-level absence is therefore weak evidence of absence.

## Limitations

- Inventory of standard algorithm usage, not vulnerability research. Using RSA or ECDSA today is normal; it is 'quantum-vulnerable' only in the sense that a future cryptographically relevant quantum computer could break it.
- Static analysis has false positives and false negatives. sonar-cryptography only recognises the libraries it has rules for (pyca/cryptography; JCA/BouncyCastle); Python code using pycryptodome, PyNaCl, paramiko or ssl, or Java code using other providers, is not seen at source level (the dependency level partly covers this).
- Dependency-level evidence (npm, crates.io, and the dependency column elsewhere) shows that a package depends on a library that provides classical public-key crypto, not that the package calls it. Transitive dependencies are weaker evidence still. Built-in platform crypto (Node.js `crypto`, Python `ssl`, Rust std has none) is invisible at this level.
- Go import-level evidence considers only the build configuration of the CI runner (linux/amd64, default tags); files behind other build tags are not seen. Importing crypto/x509 or crypto/tls is recorded as a protocol, not a family.
- Test, example and documentation files are included in the scans; each finding is counted as test or non-test by path heuristics (`non_test`), which are imperfect.
- Key/certificate material in test fixtures is common and expected. Private keys outside test-like paths are counted but their paths are withheld (hashed) pending private review; see DISCLOSURE.md.
- Some packages are cryptography libraries themselves (e.g. cryptography, golang.org/x/crypto, rustls); for them findings describe what they implement or offer, not what an application uses.
- Lists rank by different popularity metrics per ecosystem (downloads vs dependents), so ecosystems are not directly comparable; many top packages are build/test tooling with no reason to use public-key crypto.
- deps.dev lags behind fresh releases; when it has no resolved graph for the scanned version, the newest version it can resolve is used and recorded (`tools.depsdev.version` in the shard artifacts). PyPI graphs exclude optional extras (e.g. pyjwt[crypto]); crates.io direct dependencies include optional ones.
- Maven artifacts with no Java sources (Scala/Kotlin libraries, starter/aggregator jars) have only dependency-level and key/cert evidence but are counted in the Maven denominator (see `tools.sonar.status`).
- A dependency on a general-purpose crypto library (pyca/cryptography, ring, aws-lc-rs, OpenSSL bindings, BouncyCastle provider) is reported separately (`general_purpose_crypto_dep`) and does not name a family.
- Scans have per-package time limits; packages whose scan timed out or failed are marked in `status` and excluded from the denominators of the headline shares.

Tools: {"sonar-cryptography": {"via": "CBOMkit-action container (cbomkit/cbomkit-action), standalone sonar-cryptography library", "image": ["ghcr.io/cbomkit/cbomkit-action:v2.4.0"], "digest": ["ghcr.io/cbomkit/cbomkit-action@sha256:e8a8cfbfbfe47c9e277bd7ab689f645314b838325216b1bc110f83f9cadcb38d"]}, "cbomkit-theia": ["v1.2.0"], "go": ["go version go1.27.4 linux/amd64"], "deps.dev": "API v3 :dependencies (resolved graph, queried at scan time)"}
