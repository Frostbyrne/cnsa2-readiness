# Outreach log (cnsa2-readiness)

| date | target | item | status |
|---|---|---|---|
| 2026-12-09 | https://github.com/Frostbyrne/cnsa2-readiness | repo, README, CITATION.cff, LICENSE, topics, Pages site | done |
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
