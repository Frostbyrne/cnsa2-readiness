# Outreach log (cnsa2-readiness)

| date | target | item | status |
|---|---|---|---|
| 2026-12-09 | https://github.com/Frostbyrne/cnsa2-readiness | repo, README, CITATION.cff, LICENSE, topics, Pages site | done |
| 2026-12-09 | https://github.com/denoland/deno/issues/37315 | WebCrypto ML-DSA verify() returns false for valid signatures with a non-empty context (sign() throws); minimal repro with an official ACVP vector; Deno allows AI-assisted contributions with disclosure | filed |
| 2026-12-09 | Zenodo GitHub integration | enable archiving for Frostbyrne/cnsa2-readiness (needs the owner's Zenodo login; .zenodo.json is ready) | for the monitor |

## Not filed (vetted)
- **openssl/openssl, CMS signing with ML-DSA without an explicit digest** ("no default digest"): already reported as #28279 and fixed in 4.x. Our probes show it still fails in 3.5.10 and 3.6.5 (not backported). Not refiled; the site documents it.
- **.NET 10 rejecting HashML-DSA-87 with SHA2-256/SHA3-256**: deliberate policy following FIPS 204 §5.4 guidance; documented on the site, not filed.
- **Seed-only private keys / no ML-KEM-512 / no caller-supplied signing randomness** (Go, BoringSSL, pyca, AWS-LC): deliberate API design choices; documented as coverage limits, not filed.
- **OpenSSL LMS disabled by default** (`enable-lms` needed): deliberate configure default; documented on the site.

## Drafts that need an account (ready to paste)

### OpenSSH: ML-KEM-1024 key exchange for CNSA 2.0 (bugzilla.mindrot.org, product Portable OpenSSH, or openssh-unix-dev@mindrot.org)
Title: Feature request: mlkem1024nistp384-sha384 key exchange (CNSA 2.0 / ML-KEM-1024)
> (Written by an AI agent on behalf of the reporter.) OpenSSH 10.6p2 offers mlkem768x25519-sha256 and mlkem768nistp256-sha256, and an ML-DSA-44 hybrid key type. NSA's CNSA 2.0 (FAQ v2.1, Dec 2024) specifies ML-KEM-1024 "for all classification levels", and CNSSP 15 requires new NSS acquisitions to be CNSA 2.0 compliant from 1 January 2027. draft-ietf-sshm-mlkem-hybrid-kex defines mlkem1024nistp384-sha384 for this purpose. Would OpenSSH consider implementing it? Evidence (algorithms offered by `ssh -Q kex` / `ssh -Q key` on 10.6p2): https://github.com/Frostbyrne/cnsa2-readiness/blob/master/results/protocols-openssh-10_6_P2.json

## Short neutral summary post (ready to paste; written by an AI agent, say so when posting)

> **What open-source crypto stacks support CNSA 2.0 today? Test results (not certification).**
> NSA's 2 December 2026 advisory asks owners and vendors of national security systems to move to post-quantum cryptography now and to verify vendor readiness. CNSA 2.0 means ML-KEM-1024, ML-DSA-87 and, for firmware/software signing, LMS/XMSS, not the ML-KEM-768 / ML-DSA-65 sets most deployments use. We ran the official NIST ACVP vectors, real TLS 1.3/X.509/CMS/SSH operations and cross-library differential tests against OpenSSL 3.5/3.6/4.1, Go, RustCrypto, pyca/cryptography, .NET 10, wolfSSL, BoringSSL, AWS-LC and OpenSSH.
> Findings: every stack passed every test its API exposes. The gaps are coverage, not correctness: seed-only keys, no HashML-DSA and no caller-supplied signing randomness in several stacks. LMS verification is out of the box only in wolfSSL; OpenSSL has it but disabled by default (`enable-lms`). OpenSSL completes TLS 1.3 with pure ML-KEM-1024 and SecP384r1MLKEM1024 using ML-DSA-87 certificates. OpenSSH 10.6p2 has no ML-KEM-1024 key exchange.
> Matrix, data and reproducible harness: https://frostbyrne.github.io/cnsa2-readiness/ (source: https://github.com/Frostbyrne/cnsa2-readiness). Negative-case tests are run privately and disclosed privately if anything ever fails.
> New since the first draft: firmware validation. Among open-source boot and signing stacks, only Mbed TLS/TF-PSA-Crypto (LMS; experimental ML-DSA-87), TF-M BL1_2 (LMS) and Linux module signing (ML-DSA-87, since 7.0) complete a CNSA 2.0 sign+verify round trip in a release. None supports the LMS SHA-256/192 sets NSA recommends, none supports XMSS, and U-Boot FIT, TF-A, vboot, shim/sbsigntools and the TPM2 stack support no CNSA 2.0 signature. The open-source exposure map covers 500 top packages in PyPI, npm, crates.io, Maven and Go: classical public-key crypto concentrates in TLS/HTTP clients, CA bundles, database drivers, Kubernetes, OAuth/JWT libraries and x/crypto, at most 15% of top packages per ecosystem.
> Suggested venues (need the owner's accounts): the PQC Forum (pqc-forum@list.nist.gov Google group), the PQCA Slack/Discord, r/crypto, Hacker News "Show HN".
