//! cnsa2-readiness conformance driver for RustCrypto `ml-kem` and `ml-dsa`.
//! Reads JSON Lines test cases on stdin, writes one JSON line per case on stdout (PROTOCOL.md).
//! This driver never compares against expected values: it only reports what the library produced.
#![allow(deprecated)] // expanded-key import/export is deprecated upstream but is what ACVP vectors use

use std::convert::Infallible;
use std::io::{self, BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, Signature, SigningKey, VerifyingKey};
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey,
    ExpandedKeyEncoding, KeyExport, MlKem1024, MlKem512, MlKem768, Seed as KemSeed, B32,
};
use serde_json::{json, Map, Value};

const VERSION: &str = "ml-kem 0.3.6 / ml-dsa 0.1.2";

type Out = Result<Map<String, Value>, (String, String)>; // Err((status, detail))

fn unsupported<T>(d: &str) -> Result<T, (String, String)> {
    Err(("unsupported".into(), d.into()))
}
fn error<T>(d: impl Into<String>) -> Result<T, (String, String)> {
    Err(("error".into(), d.into()))
}

fn field<'a>(c: &'a Value, k: &str) -> Result<&'a str, (String, String)> {
    c.get(k).and_then(|v| v.as_str()).ok_or_else(|| ("error".to_string(), format!("missing field {k}")))
}
fn hexf(c: &Value, k: &str) -> Result<Vec<u8>, (String, String)> {
    hex::decode(field(c, k)?).map_err(|e| ("error".to_string(), format!("bad hex in {k}: {e}")))
}
fn fixed<const N: usize>(v: &[u8], what: &str) -> Result<[u8; N], (String, String)> {
    v.try_into().map_err(|_| ("error".to_string(), format!("{what}: expected {N} bytes, got {}", v.len())))
}
fn obj(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}
fn hx(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}

/// An RNG that yields exactly the caller-supplied 32-byte `rnd` (ML-DSA hedged signing with explicit rnd).
struct FixedRng {
    buf: [u8; 32],
    pos: usize,
}
#[derive(Debug)]
struct Exhausted;
impl std::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("fixed rnd exhausted")
    }
}
impl std::error::Error for Exhausted {}
impl rand_core::TryRng for FixedRng {
    type Error = Exhausted;
    fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
        if self.pos + dst.len() > self.buf.len() {
            return Err(Exhausted);
        }
        dst.copy_from_slice(&self.buf[self.pos..self.pos + dst.len()]);
        self.pos += dst.len();
        Ok(())
    }
}
impl rand_core::TryCryptoRng for FixedRng {}
#[allow(dead_code)]
fn _infallible(_: Infallible) {}

// ---------------------------------------------------------------- ML-KEM

macro_rules! mlkem_impl {
    ($P:ty, $c:expr, $op:expr) => {{
        let c = $c;
        match $op {
            "mlkem.keygen" => {
                let d = hexf(c, "d")?;
                let z = hexf(c, "z")?;
                let mut s = [0u8; 64];
                s[..32].copy_from_slice(&fixed::<32>(&d, "d")?);
                s[32..].copy_from_slice(&fixed::<32>(&z, "z")?);
                let dk = DecapsulationKey::<$P>::from_seed(KemSeed::from(s));
                let ek = dk.encapsulation_key().to_bytes();
                let dkx = dk.to_expanded_bytes();
                Ok(obj(&[("ek", hx(&ek)), ("dk", hx(&dkx))]))
            }
            "mlkem.encap" => {
                let ekb = hexf(c, "ek")?;
                let m = fixed::<32>(&hexf(c, "m")?, "m")?;
                let key = ml_kem::Key::<EncapsulationKey<$P>>::try_from(ekb.as_slice())
                    .map_err(|_| ("error".to_string(), format!("ek length {} invalid for param", ekb.len())))?;
                let ek = match EncapsulationKey::<$P>::new(&key) {
                    Ok(k) => k,
                    Err(_) => return error("library rejected ek at import (InvalidKey)"),
                };
                let (ct, k) = ek.encapsulate_deterministic(&B32::from(m));
                Ok(obj(&[("c", hx(&ct)), ("k", hx(&k))]))
            }
            "mlkem.decap" => {
                let dkb = hexf(c, "dk")?;
                let cb = hexf(c, "c")?;
                let dke = ExpandedDecapsulationKey::<$P>::try_from(dkb.as_slice())
                    .map_err(|_| ("error".to_string(), format!("dk length {} invalid for param", dkb.len())))?;
                let dk = match DecapsulationKey::<$P>::from_expanded_bytes(&dke) {
                    Ok(k) => k,
                    Err(_) => return error("library rejected expanded dk at import (InvalidKey)"),
                };
                let ct = match Ciphertext::<$P>::try_from(cb.as_slice()) {
                    Ok(x) => x,
                    Err(_) => return error(format!("ciphertext length {} invalid for param (type check)", cb.len())),
                };
                let k = dk.decapsulate(&ct);
                Ok(obj(&[("k", hx(&k))]))
            }
            "mlkem.ekcheck" => {
                // accepted = EncapsulationKey::new (FIPS 203 7.2 type + modulus check) succeeds
                let ekb = hexf(c, "ek")?;
                let acc = match ml_kem::Key::<EncapsulationKey<$P>>::try_from(ekb.as_slice()) {
                    Err(_) => false, // wrong length: cannot be constructed as the library's key type
                    Ok(key) => EncapsulationKey::<$P>::new(&key).is_ok(),
                };
                Ok(obj(&[("accepted", Value::Bool(acc))]))
            }
            "mlkem.dkcheck" => {
                // accepted = DecapsulationKey::from_expanded_bytes succeeds (ek modulus check + H(ek) check)
                let dkb = hexf(c, "dk")?;
                let acc = match ExpandedDecapsulationKey::<$P>::try_from(dkb.as_slice()) {
                    Err(_) => false,
                    Ok(dke) => DecapsulationKey::<$P>::from_expanded_bytes(&dke).is_ok(),
                };
                Ok(obj(&[("accepted", Value::Bool(acc))]))
            }
            _ => unsupported("unknown op"),
        }
    }};
}

fn mlkem(c: &Value, op: &str) -> Out {
    match field(c, "param")? {
        "ML-KEM-512" => mlkem_impl!(MlKem512, c, op),
        "ML-KEM-768" => mlkem_impl!(MlKem768, c, op),
        "ML-KEM-1024" => mlkem_impl!(MlKem1024, c, op),
        p => unsupported(&format!("unknown parameter set {p}")),
    }
}

// ---------------------------------------------------------------- ML-DSA

macro_rules! mldsa_impl {
    ($P:ty, $c:expr, $op:expr) => {{
        let c = $c;
        match $op {
            "mldsa.keygen" => {
                let seed = fixed::<32>(&hexf(c, "seed")?, "seed")?;
                let kp = SigningKey::<$P>::from_seed(&ml_dsa::Seed::from(seed));
                let pk = kp.expanded_key().verifying_key().encode();
                let sk = kp.expanded_key().to_expanded();
                Ok(obj(&[("pk", hx(&pk)), ("sk", hx(&sk))]))
            }
            "mldsa.sign" => {
                let iface = field(c, "interface")?;
                let prehash = field(c, "prehash")?;
                if prehash == "preHash" {
                    return unsupported("no HashML-DSA (pre-hash) API in ml-dsa");
                }
                let skb = hexf(c, "sk")?;
                let ske = ml_dsa::ExpandedSigningKeyBytes::<$P>::try_from(skb.as_slice())
                    .map_err(|_| ("error".to_string(), format!("sk length {} invalid for param", skb.len())))?;
                let sk = ExpandedSigningKey::<$P>::from_expanded(&ske);
                let det = c.get("deterministic").and_then(|v| v.as_bool()).unwrap_or(false);
                let rnd: [u8; 32] = if det { [0u8; 32] } else { fixed::<32>(&hexf(c, "rnd")?, "rnd")? };
                let sig: Signature<$P> = match iface {
                    "external" => {
                        let m = hexf(c, "message")?;
                        let ctx = hexf(c, "context").unwrap_or_default();
                        let r = if det {
                            sk.sign_deterministic(&m, &ctx)
                        } else {
                            sk.sign_randomized(&m, &ctx, &mut FixedRng { buf: rnd, pos: 0 })
                        };
                        match r {
                            Ok(s) => s,
                            Err(e) => return error(format!("library sign error: {e:?}")),
                        }
                    }
                    "internal" => {
                        if c.get("mu").is_some() {
                            let mu = fixed::<64>(&hexf(c, "mu")?, "mu")?;
                            let mu = ml_dsa::common::array::Array::from(mu);
                            if det {
                                sk.sign_mu_deterministic(&mu)
                            } else {
                                match sk.sign_mu_randomized(&mu, &mut FixedRng { buf: rnd, pos: 0 }) {
                                    Ok(s) => s,
                                    Err(e) => return error(format!("library sign error: {e:?}")),
                                }
                            }
                        } else {
                            let m = hexf(c, "message")?;
                            sk.sign_internal(&[&m], &ml_dsa::B32::from(rnd))
                        }
                    }
                    other => return unsupported(&format!("unknown interface {other}")),
                };
                Ok(obj(&[("signature", hx(&sig.encode()))]))
            }
            "mldsa.verify" => {
                let iface = field(c, "interface")?;
                let prehash = field(c, "prehash")?;
                if prehash == "preHash" {
                    return unsupported("no HashML-DSA (pre-hash) API in ml-dsa");
                }
                let pkb = hexf(c, "pk")?;
                let sigb = hexf(c, "signature")?;
                let pke = match ml_dsa::EncodedVerifyingKey::<$P>::try_from(pkb.as_slice()) {
                    Ok(x) => x,
                    Err(_) => return Ok(obj(&[("accepted", Value::Bool(false))])), // wrong pk length: not importable
                };
                let vk = VerifyingKey::<$P>::decode(&pke);
                // Signature::try_from(&[u8]) = length check + sigDecode (hint/z-range checks) inside the library
                let sig = match Signature::<$P>::try_from(sigb.as_slice()) {
                    Ok(s) => s,
                    Err(_) => return Ok(obj(&[("accepted", Value::Bool(false))])),
                };
                let acc = match iface {
                    "external" => {
                        let m = hexf(c, "message")?;
                        let ctx = hexf(c, "context").unwrap_or_default();
                        vk.verify_with_context(&m, &ctx, &sig)
                    }
                    "internal" => {
                        if c.get("mu").is_some() {
                            let mu = fixed::<64>(&hexf(c, "mu")?, "mu")?;
                            vk.verify_mu(&ml_dsa::common::array::Array::from(mu), &sig)
                        } else {
                            let m = hexf(c, "message")?;
                            vk.verify_internal(&m, &sig)
                        }
                    }
                    other => return unsupported(&format!("unknown interface {other}")),
                };
                Ok(obj(&[("accepted", Value::Bool(acc))]))
            }
            _ => unsupported("unknown op"),
        }
    }};
}

fn mldsa(c: &Value, op: &str) -> Out {
    match field(c, "param")? {
        "ML-DSA-44" => mldsa_impl!(MlDsa44, c, op),
        "ML-DSA-65" => mldsa_impl!(MlDsa65, c, op),
        "ML-DSA-87" => mldsa_impl!(MlDsa87, c, op),
        p => unsupported(&format!("unknown parameter set {p}")),
    }
}

fn handle(c: &Value) -> Out {
    let op = field(c, "op")?;
    match op {
        o if o.starts_with("mlkem.") => mlkem(c, o),
        o if o.starts_with("mldsa.") => mldsa(c, o),
        "lms.verify" => unsupported("RustCrypto ml-kem/ml-dsa driver: no LMS (use the lms crate)"),
        o => unsupported(&format!("unknown op {o}")),
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {})); // panics are reported per case as status=error
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    writeln!(out, "{}", json!({"id": "__meta__", "library": "rustcrypto", "version": VERSION})).unwrap();
    out.flush().unwrap();
    for line in io::stdin().lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let case: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                writeln!(out, "{}", json!({"id": null, "status": "error", "detail": format!("bad json: {e}")})).unwrap();
                continue;
            }
        };
        let id = case.get("id").cloned().unwrap_or(Value::Null);
        let res = catch_unwind(AssertUnwindSafe(|| handle(&case)));
        let mut o = Map::new();
        o.insert("id".into(), id);
        match res {
            Ok(Ok(m)) => {
                o.insert("status".into(), "ok".into());
                o.extend(m);
            }
            Ok(Err((st, d))) => {
                o.insert("status".into(), st.into());
                o.insert("detail".into(), d.into());
            }
            Err(p) => {
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "panic".into());
                o.insert("status".into(), "error".into());
                o.insert("detail".into(), format!("library panicked: {msg}").into());
            }
        }
        writeln!(out, "{}", Value::Object(o)).unwrap();
    }
    out.flush().unwrap();
}
