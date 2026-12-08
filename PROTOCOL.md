# Driver protocol

A **driver** is a small program that exercises ONE library. The harness feeds it test cases and
compares its outputs itself (drivers never decide pass/fail).

* Input: JSON Lines on **stdin**, one test case per line.
* Output: JSON Lines on **stdout**, exactly one line per input line, same order, with the same `"id"`.
* All byte strings are **lower- or upper-case hex** (harness normalises case).
* Never crash on one case: on an exception, emit `{"id":..., "status":"error", "detail":"..."}`
  and continue. If the library has no API for the operation/parameter set, emit
  `{"id":..., "status":"unsupported", "detail":"why"}`.
* Otherwise emit `{"id":..., "status":"ok", ...outputs...}`.
* First line of output may optionally be `{"id":"__meta__","library":"...","version":"..."}`
  (emitted before reading input; the harness also accepts it anywhere).

## Operations (field `op`)

| op | inputs | outputs on status ok |
|---|---|---|
| `mlkem.keygen` | `param` ("ML-KEM-512/768/1024"), `d`, `z` (32 B each) | `ek`, `dk` (expanded FIPS 203 dk; if the API only exposes a 64-byte seed form, return `dk_seed` = d‖z instead and the harness records "seed-only") |
| `mlkem.encap` | `param`, `ek`, `m` (32 B randomness) | `c`, `k` |
| `mlkem.decap` | `param`, `dk` (expanded), `c` | `k` |
| `mlkem.ekcheck` | `param`, `ek` | `accepted` (bool): did the library accept this encapsulation key for import/use |
| `mlkem.dkcheck` | `param`, `dk` (expanded) | `accepted` (bool) |
| `mldsa.keygen` | `param` ("ML-DSA-44/65/87"), `seed` (32 B ξ) | `pk`, `sk` (expanded FIPS 204 sk) |
| `mldsa.sign` | `param`, `sk`, `message` **or** `mu`, `context` (hex, may be ""), `interface` ("external"/"internal"), `prehash` ("pure"/"preHash"/"none"), `hashAlg`, `deterministic` (bool), `rnd` (32 B, when not deterministic) | `signature` |
| `mldsa.verify` | `param`, `pk`, `message` **or** `mu`, `context`, `interface`, `prehash`, `hashAlg`, `signature` | `accepted` (bool) |
| `lms.verify` | `param` (ACVP lmsMode/lmOtsMode), `pk`, `message`, `signature` | `accepted` (bool) |

Semantics follow FIPS 203 / FIPS 204 / SP 800-208 and the NIST ACVP JSON vectors. `interface`
"external" = ML-DSA.Sign/Verify (Alg. 2/3, with context); "internal" = ML-DSA.Sign_internal on M' (with
`mu` = externally computed μ when `mu` is present). `prehash` "preHash" = HashML-DSA with `hashAlg`.
