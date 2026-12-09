# CNSA 2.0 readiness and conformance lab

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25011695.svg)](https://doi.org/10.5281/zenodo.25011695)

**Which open-source cryptography stacks implement the CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, LMS/XMSS), and do they implement them correctly?** This is verified **by running code** against the official NIST ACVP test vectors and with real protocol handshakes, not by reading documentation.

**Results page: https://frostbyrne.github.io/cnsa2-readiness/** (rebuilt weekly by GitHub Actions)

NSA's CNSA 2.0 requires new National Security System acquisitions to be CNSA 2.0 compliant from **1 January 2027** ([what CNSA 2.0 asks for, with quotes](docs/CNSA2.md)). Most post-quantum deployments use ML-KEM-768 and ML-DSA-44/65, which are **not** CNSA 2.0 parameter sets. This lab checks the Level-V sets that CNSA 2.0 actually requires.

> These are **test results, not certification**. Nothing here states that a product is compliant with CNSA 2.0 or approved by anyone.

## What is tested

| layer | how |
|---|---|
| ML-KEM (FIPS 203) keyGen, encaps, decaps, key checks | official ACVP vectors (usnistgov/ACVP-Server, pinned commit) |
| ML-DSA (FIPS 204) keyGen, sigGen (pure, internal, external-μ, HashML-DSA; deterministic and hedged), sigVer | official ACVP vectors |
| LMS verification (SP 800-208, SHA-256/192) | official ACVP vectors |
| TLS 1.3 key exchange (pure ML-KEM-1024, SecP384r1MLKEM1024) with ML-DSA-87 certificates | real handshakes ([probes/protocols.py](probes/protocols.py)) |
| X.509 and CMS (ML-DSA-87 signatures, ML-KEM-1024 KEMRecipientInfo) | real operations |
| SSH | algorithms the OpenSSH client offers |

Stacks: OpenSSL 3.5 LTS / 3.6 / 4.1, Go standard library, RustCrypto (`ml-kem`, `ml-dsa`), pyca/cryptography, .NET 10, wolfSSL, BoringSSL, AWS-LC and OpenSSH. Each library has a small **driver** ([drivers/](drivers/)) that only computes outputs; the **harness** ([harness/run.py](harness/run.py)) compares them with the expected values, so no driver judges its own results. See [PROTOCOL.md](PROTOCOL.md).

## Reproduce

```sh
python3 tools/fetch_vectors.py --commit "$(python3 -c "import json;print(json.load(open('vectors/SOURCE.json'))['acvp_server_commit'])")"
bash ci/stack.sh openssl-3.6.5          # or go-stable, rustcrypto, pyca, dotnet, wolfssl-5.9.4, awslc-5.16.0, ...
python3 site/build.py                   # rebuild docs/index.html from results/*.json
```

## Disclosure

Negative cases (modified ciphertexts, malformed keys, invalid signatures) are run **only privately**, because Actions logs on a public repository are world-readable. Their outcome is published per library only after review, or after coordinated disclosure if anything fails. Anything security-relevant goes privately to the project concerned. See [DISCLOSURE.md](DISCLOSURE.md). So far **no negative case has failed in any stack**.

## Provenance

This project, including the drivers, harness, probes, site and any issues filed, was built by an AI agent (Anthropic Claude) working on behalf of the repository owner. Every number is reproducible from the scripts above.
