# What CNSA 2.0 asks for (from NSA's own documents)

Sources:
- NSA, *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ*, U/OO/194427-22, PP-24-4014, Dec 2024, Ver. 2.1 ([PDF](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)).
- NSA, *Announcing the Commercial National Security Algorithm Suite 2.0*, PP-22-1338, Sep 2022, Ver. 1.0 ([PDF](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)).

This page summarises those documents for the purpose of the test matrix. It is not guidance, and the test
results in this repository are **test results, not certification or a statement of compliance**.

## Algorithms and parameter sets

| function | CNSA 2.0 | note (quoted from the FAQ) |
|---|---|---|
| key establishment | **ML-KEM-1024** | "ML-KEM-1024 for all classification levels." |
| digital signature (general) | **ML-DSA-87** | "ML-DSA-87 for all classification levels." |
| firmware / software signing | **LMS**, **XMSS** (SP 800-208) | LMS: "All parameters approved for all classification levels. LMS SHA-256/192 is recommended." XMSS: "All parameters approved…" — "HSS and XMSSMT are not allowed." |
| symmetric encryption | AES-256 | "Use 256-bit keys for all classification levels." |
| hashing | SHA-384 / SHA-512 | SHA-3 only "for internal hardware functionality only (e.g., boot-up integrity checks)" |

So the widely deployed **ML-KEM-768 / X25519MLKEM768** and **ML-DSA-44/65** parameter sets are not CNSA 2.0
parameter sets (the documents specify Level V parameters "for all classification levels"). SLH-DSA "is not
part of CNSA and is not approved for any use in NSS."

## Hybrids

"NSA … will not require NSS developers to use hybrid certified products for security purposes. However,
product availability and interoperability requirements may lead to adopting hybrid solutions." The named
exception is IKEv2 ("continue the use of CNSA 1.0 key establishment algorithms, but fortified by key
establishment using ML-KEM-1024").

## Timeline

- FAQ v2.1: "CNSSP 15 states that by **January 1, 2027**, all new acquisitions for NSS will be required to be
  CNSA 2.0 compliant unless otherwise noted." "By December 31, 2030, all equipment and services that cannot
  support CNSA 2.0 must be phased out unless otherwise noted, and by December 31, 2031, CNSA 2.0 algorithms are
  mandated for use unless otherwise noted."
- 2022 advisory, by category ("support and prefer" → "exclusively use"): software/firmware signing 2025 → 2030;
  web browsers/servers and cloud services 2025 → 2033; traditional networking equipment (VPNs, routers)
  2026 → 2030; operating systems 2027 → 2033; niche equipment 2030 → 2033; custom/legacy: update or replace by 2033.
