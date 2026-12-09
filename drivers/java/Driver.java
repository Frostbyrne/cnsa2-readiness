// Conformance driver for Java crypto providers: Bouncy Castle (bcprov low-level API) or the JDK's own
// SunJCE (ML-KEM) / SUN (ML-DSA, HSS/LMS) providers.
//
//   java -cp bcprov.jar:drivers/java/out Driver BC     (Bouncy Castle lightweight API)
//   java -cp drivers/java/out Driver SUN               (JDK 24+ JCA API only)
//
// Reads JSON Lines test cases on stdin, writes exactly one JSON line per case on stdout (PROTOCOL.md).
// It never compares against expected values; the harness does that.
//
// Randomized APIs: where the only way to supply FIPS randomness (d||z, m, xi, rnd) is a SecureRandom, the
// driver passes a StrictRandom that hands out exactly the expected bytes and throws if the provider asks
// for any other amount or calls it a second time; any unconsumed bytes also make the case an error. So a
// pass proves the SecureRandom output is used as the FIPS 203/204 randomness input, not something else.
// Such outputs carry "via":"fixed SecureRandom" (ignored by the harness).
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.*;

public class Driver {
    // ---------------------------------------------------------------- minimal flat JSON
    static Map<String, Object> parse(String s) {
        Map<String, Object> m = new LinkedHashMap<>();
        int[] i = {0};
        ws(s, i); expect(s, i, '{'); ws(s, i);
        if (s.charAt(i[0]) == '}') return m;
        while (true) {
            ws(s, i); String k = str(s, i); ws(s, i); expect(s, i, ':'); ws(s, i);
            m.put(k, val(s, i)); ws(s, i);
            char c = s.charAt(i[0]++);
            if (c == '}') return m;
            if (c != ',') throw new IllegalArgumentException("bad json");
        }
    }
    static void ws(String s, int[] i) { while (i[0] < s.length() && Character.isWhitespace(s.charAt(i[0]))) i[0]++; }
    static void expect(String s, int[] i, char c) { if (s.charAt(i[0]++) != c) throw new IllegalArgumentException("expected " + c); }
    static String str(String s, int[] i) {
        expect(s, i, '"'); StringBuilder b = new StringBuilder();
        while (true) {
            char c = s.charAt(i[0]++);
            if (c == '"') return b.toString();
            if (c == '\\') {
                char e = s.charAt(i[0]++);
                switch (e) {
                    case 'n': b.append('\n'); break; case 't': b.append('\t'); break; case 'r': b.append('\r'); break;
                    case 'b': b.append('\b'); break; case 'f': b.append('\f'); break;
                    case 'u': b.append((char) Integer.parseInt(s.substring(i[0], i[0] + 4), 16)); i[0] += 4; break;
                    default: b.append(e);
                }
            } else b.append(c);
        }
    }
    static Object val(String s, int[] i) {
        char c = s.charAt(i[0]);
        if (c == '"') return str(s, i);
        if (s.startsWith("true", i[0])) { i[0] += 4; return Boolean.TRUE; }
        if (s.startsWith("false", i[0])) { i[0] += 5; return Boolean.FALSE; }
        if (s.startsWith("null", i[0])) { i[0] += 4; return null; }
        int j = i[0]; while (j < s.length() && "+-0123456789.eE".indexOf(s.charAt(j)) >= 0) j++;
        String n = s.substring(i[0], j); i[0] = j; return n;
    }
    static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    static String obj(Object id, Object... kv) {
        StringBuilder b = new StringBuilder("{\"id\":").append(id == null ? "null" : q(id.toString()));
        for (int k = 0; k < kv.length; k += 2) {
            b.append(',').append(q((String) kv[k])).append(':');
            Object v = kv[k + 1];
            if (v instanceof Boolean) b.append(v); else if (v instanceof byte[]) b.append(q(hex((byte[]) v))); else b.append(q(String.valueOf(v)));
        }
        return b.append('}').toString();
    }
    static final HexFormat HF = HexFormat.of();
    static String hex(byte[] b) { return HF.formatHex(b); }
    static byte[] hx(Map<String, Object> c, String k) {
        Object v = c.get(k);
        if (!(v instanceof String)) throw new IllegalArgumentException("missing field " + k);
        return HF.parseHex(((String) v).toLowerCase());
    }
    static boolean has(Map<String, Object> c, String k) { return c.get(k) instanceof String; }

    // ---------------------------------------------------------------- strict SecureRandom
    static final class StrictRandom extends SecureRandom {
        final byte[] buf; int pos = 0; final String what;
        StrictRandom(byte[] buf, String what) { super(); this.buf = buf.clone(); this.what = what; }
        @Override public synchronized void nextBytes(byte[] out) {
            if (pos + out.length > buf.length)
                throw new IllegalStateException("provider requested " + out.length + " random bytes beyond the " + buf.length + "-byte " + what);
            System.arraycopy(buf, pos, out, 0, out.length); pos += out.length;
        }
        @Override public byte[] generateSeed(int n) { throw new IllegalStateException("generateSeed called"); }
        @Override public int nextInt() { throw new IllegalStateException("nextInt called"); }
        @Override public long nextLong() { throw new IllegalStateException("nextLong called"); }
        void requireConsumed() { if (pos != buf.length) throw new IllegalStateException("provider consumed " + pos + " of " + buf.length + " bytes of " + what); }
    }

    static final class Unsupported extends RuntimeException { Unsupported(String m) { super(m); } }

    interface Ops { String handle(Map<String, Object> c) throws Exception; String library(); String version(); }

    static int mlkemK(String p) {
        switch (p) { case "ML-KEM-512": return 2; case "ML-KEM-768": return 3; case "ML-KEM-1024": return 4; }
        throw new Unsupported("unknown param " + p);
    }
    // ML-DSA (k, l, eta)
    static int[] mldsaKLE(String p) {
        switch (p) { case "ML-DSA-44": return new int[]{4, 4, 2}; case "ML-DSA-65": return new int[]{6, 5, 4}; case "ML-DSA-87": return new int[]{8, 7, 2}; }
        throw new Unsupported("unknown param " + p);
    }
    static byte[] cat(byte[]... a) {
        int n = 0; for (byte[] x : a) n += x.length;
        byte[] r = new byte[n]; int o = 0; for (byte[] x : a) { System.arraycopy(x, 0, r, o, x.length); o += x.length; } return r;
    }
    static byte[] sub(byte[] b, int off, int len) {
        if (off + len > b.length) throw new IllegalArgumentException("input too short");
        return Arrays.copyOfRange(b, off, off + len);
    }

    // ================================================================ Bouncy Castle (lightweight API)
    static final class BC implements Ops {
        public String library() { return "bouncycastle"; }
        public String version() {
            String v = org.bouncycastle.jce.provider.BouncyCastleProvider.class.getPackage().getImplementationVersion();
            if (v == null) v = new org.bouncycastle.jce.provider.BouncyCastleProvider().getVersionStr();
            return "bcprov-jdk18on " + v + " (java " + System.getProperty("java.version") + ")";
        }
        static org.bouncycastle.crypto.params.MLKEMParameters kp(String p) {
            switch (p) {
                case "ML-KEM-512": return org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_512;
                case "ML-KEM-768": return org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_768;
                case "ML-KEM-1024": return org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_1024;
            }
            throw new Unsupported("unknown param " + p);
        }
        static org.bouncycastle.crypto.params.MLDSAParameters dp(String p, boolean sha512) {
            switch (p) {
                case "ML-DSA-44": return sha512 ? org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_44_with_sha512 : org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_44;
                case "ML-DSA-65": return sha512 ? org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65_with_sha512 : org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65;
                case "ML-DSA-87": return sha512 ? org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_87_with_sha512 : org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_87;
            }
            throw new Unsupported("unknown param " + p);
        }
        /** expanded FIPS 203 dk = dk_pke(384k) || ek(384k+32) || H(ek)(32) || z(32) */
        static org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters importDk(String p, byte[] dk) {
            int k = mlkemK(p);
            if (dk.length != 768 * k + 96) throw new IllegalArgumentException("dk length " + dk.length);
            byte[] s = sub(dk, 0, 384 * k), t = sub(dk, 384 * k, 384 * k), rho = sub(dk, 768 * k, 32),
                   hpk = sub(dk, 768 * k + 32, 32), z = sub(dk, 768 * k + 64, 32);
            return new org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters(kp(p), s, hpk, z, t, rho);
        }
        /** expanded FIPS 204 sk = rho(32) || K(32) || tr(64) || s1 || s2 || t0 */
        static org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters importSk(String p, byte[] sk, boolean sha512) {
            int[] kle = mldsaKLE(p); int k = kle[0], l = kle[1], etaB = kle[2] == 2 ? 96 : 128;
            int len = 128 + (k + l) * etaB + 416 * k;
            if (sk.length != len) throw new IllegalArgumentException("sk length " + sk.length);
            int o = 128;
            byte[] s1 = sub(sk, o, l * etaB); o += l * etaB;
            byte[] s2 = sub(sk, o, k * etaB); o += k * etaB;
            byte[] t0 = sub(sk, o, 416 * k);
            return new org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters(dp(p, sha512), sub(sk, 0, 32), sub(sk, 32, 32), sub(sk, 64, 64), s1, s2, t0, null);  // t1 not part of sk; unused for signing
        }
        /** exposes BC's (protected) ML-DSA.Sign_internal / Verify_internal on a raw M' */
        static final class InternalSigner extends org.bouncycastle.crypto.signers.MLDSASigner {
            byte[] signInternal(byte[] mp, byte[] rnd) { return internalGenerateSignature(mp, rnd); }
            boolean verifyInternal(byte[] mp, byte[] sig) { return internalVerifySignature(mp, sig); }
        }

        public String handle(Map<String, Object> c) throws Exception {
            String op = (String) c.get("op"), p = (String) c.get("param");
            switch (op) {
                case "mlkem.keygen": {
                    org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters sk =
                        new org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters(kp(p), cat(hx(c, "d"), hx(c, "z")));
                    byte[] dk = sk.getParametersWithFormat(org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters.EXPANDED_KEY).getEncoded();
                    return obj(c.get("id"), "status", "ok", "ek", sk.getPublicKeyParameters().getEncoded(), "dk", dk);
                }
                case "mlkem.encap": {
                    org.bouncycastle.crypto.params.MLKEMPublicKeyParameters ek = new org.bouncycastle.crypto.params.MLKEMPublicKeyParameters(kp(p), hx(c, "ek"));
                    org.bouncycastle.crypto.SecretWithEncapsulation r = org.bouncycastle.crypto.kems.MLKEMGenerator.internalGenerateEncapsulated(ek, hx(c, "m"));
                    return obj(c.get("id"), "status", "ok", "c", r.getEncapsulation(), "k", r.getSecret());
                }
                case "mlkem.decap": {
                    org.bouncycastle.crypto.kems.MLKEMExtractor x = new org.bouncycastle.crypto.kems.MLKEMExtractor(importDk(p, hx(c, "dk")));
                    return obj(c.get("id"), "status", "ok", "k", x.extractSecret(hx(c, "c")));
                }
                case "mlkem.ekcheck": {
                    boolean acc;
                    try {
                        org.bouncycastle.crypto.params.MLKEMPublicKeyParameters ek = new org.bouncycastle.crypto.params.MLKEMPublicKeyParameters(kp(p), hx(c, "ek"));
                        org.bouncycastle.crypto.kems.MLKEMGenerator.internalGenerateEncapsulated(ek, new byte[32]);
                        acc = true;
                    } catch (IllegalArgumentException | IllegalStateException e) { acc = false; }
                    return obj(c.get("id"), "status", "ok", "accepted", acc);
                }
                case "mlkem.dkcheck": {
                    boolean acc;
                    try {
                        org.bouncycastle.crypto.kems.MLKEMExtractor x = new org.bouncycastle.crypto.kems.MLKEMExtractor(importDk(p, hx(c, "dk")));
                        x.extractSecret(new byte[x.getEncapsulationLength()]);
                        acc = true;
                    } catch (IllegalArgumentException | IllegalStateException e) { acc = false; }
                    return obj(c.get("id"), "status", "ok", "accepted", acc);
                }
                case "mldsa.keygen": {
                    org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters sk = new org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters(dp(p, false), hx(c, "seed"));
                    byte[] skx = sk.getParametersWithFormat(org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters.EXPANDED_KEY).getEncoded();
                    return obj(c.get("id"), "status", "ok", "pk", sk.getPublicKey(), "sk", skx);
                }
                case "mldsa.sign": return sign(c, p);
                case "mldsa.verify": return verify(c, p);
                case "lms.verify": {
                    org.bouncycastle.crypto.params.LMSPublicKeyParameters pk;
                    try { pk = org.bouncycastle.crypto.params.LMSPublicKeyParameters.getInstance(hx(c, "pk")); }
                    catch (Exception e) { throw new Unsupported("LMSPublicKeyParameters.getInstance rejected the key type: " + e); }
                    org.bouncycastle.crypto.signers.LMSSigner s = new org.bouncycastle.crypto.signers.LMSSigner();
                    s.init(false, pk);
                    boolean acc;
                    try { acc = s.verifySignature(hx(c, "message"), hx(c, "signature")); }
                    catch (IllegalStateException | IllegalArgumentException e) { acc = false; }
                    return obj(c.get("id"), "status", "ok", "accepted", acc);
                }
            }
            throw new Unsupported("unknown op " + op);
        }

        String sign(Map<String, Object> c, String p) throws Exception {
            String iface = (String) c.get("interface"), pre = (String) c.get("prehash"), ha = (String) c.get("hashAlg");
            boolean det = Boolean.TRUE.equals(c.get("deterministic"));
            boolean prehash = "preHash".equals(pre);
            if (prehash && !"SHA2-512".equals(ha)) throw new Unsupported("HashMLDSASigner supports only SHA2-512 pre-hash (ml_dsa_*_with_sha512); not " + ha);
            org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters sk = importSk(p, hx(c, "sk"), prehash);
            StrictRandom rnd = det ? null : new StrictRandom(hx(c, "rnd"), "rnd");
            org.bouncycastle.crypto.CipherParameters kp = det ? sk : new org.bouncycastle.crypto.params.ParametersWithRandom(sk, rnd);
            byte[] sig;
            if ("internal".equals(iface)) {
                if (has(c, "mu")) {
                    org.bouncycastle.crypto.signers.MLDSASigner s = new org.bouncycastle.crypto.signers.MLDSASigner();
                    s.init(true, kp);
                    sig = s.generateMuSignature(hx(c, "mu"));
                } else {
                    InternalSigner s = new InternalSigner();
                    s.init(true, sk);   // rnd passed explicitly to Sign_internal below
                    sig = s.signInternal(hx(c, "message"), det ? new byte[32] : hx(c, "rnd"));
                    rnd = null;
                }
            } else {
                byte[] ctx = has(c, "context") ? hx(c, "context") : new byte[0];
                org.bouncycastle.crypto.CipherParameters cp = new org.bouncycastle.crypto.params.ParametersWithContext(kp, ctx);
                org.bouncycastle.crypto.Signer s = prehash ? new org.bouncycastle.crypto.signers.HashMLDSASigner() : new org.bouncycastle.crypto.signers.MLDSASigner();
                s.init(true, cp);
                byte[] m = hx(c, "message"); s.update(m, 0, m.length);
                sig = s.generateSignature();
            }
            if (rnd != null) rnd.requireConsumed();
            return det || rnd == null ? obj(c.get("id"), "status", "ok", "signature", sig)
                                      : obj(c.get("id"), "status", "ok", "signature", sig, "via", "fixed SecureRandom");
        }

        String verify(Map<String, Object> c, String p) throws Exception {
            String iface = (String) c.get("interface"), pre = (String) c.get("prehash"), ha = (String) c.get("hashAlg");
            boolean prehash = "preHash".equals(pre);
            if (prehash && !"SHA2-512".equals(ha)) throw new Unsupported("HashMLDSASigner supports only SHA2-512 pre-hash (ml_dsa_*_with_sha512); not " + ha);
            org.bouncycastle.crypto.params.MLDSAPublicKeyParameters pk = new org.bouncycastle.crypto.params.MLDSAPublicKeyParameters(dp(p, prehash), hx(c, "pk"));
            byte[] sig = hx(c, "signature");
            boolean acc;
            if ("internal".equals(iface)) {
                if (has(c, "mu")) {
                    org.bouncycastle.crypto.signers.MLDSASigner s = new org.bouncycastle.crypto.signers.MLDSASigner();
                    s.init(false, pk);
                    acc = s.verifyMuSignature(hx(c, "mu"), sig);
                } else {
                    InternalSigner s = new InternalSigner();
                    s.init(false, pk);
                    acc = s.verifyInternal(hx(c, "message"), sig);
                }
            } else {
                byte[] ctx = has(c, "context") ? hx(c, "context") : new byte[0];
                org.bouncycastle.crypto.Signer s = prehash ? new org.bouncycastle.crypto.signers.HashMLDSASigner() : new org.bouncycastle.crypto.signers.MLDSASigner();
                s.init(false, new org.bouncycastle.crypto.params.ParametersWithContext(pk, ctx));
                byte[] m = hx(c, "message"); s.update(m, 0, m.length);
                acc = s.verifySignature(sig);
            }
            return obj(c.get("id"), "status", "ok", "accepted", acc);
        }
    }

    // ================================================================ JDK SunJCE / SUN (JCA API only)
    static final class SUN implements Ops {
        public String library() { return "jdk"; }
        public String version() {
            return "JDK " + System.getProperty("java.runtime.version") + " (" + System.getProperty("java.vendor") + "; SunJCE ML-KEM, SUN ML-DSA, SUN HSS/LMS)";
        }
        SUN() {
            // ask the JDK to encode new private keys in the expanded FIPS form (default: seed only)
            Security.setProperty("jdk.mlkem.pkcs8.encoding", "expandedkey");
            Security.setProperty("jdk.mldsa.pkcs8.encoding", "expandedkey");
        }
        final Map<String, byte[]> spkiHdr = new HashMap<>(), pkcs8Hdr = new HashMap<>();

        /** DER prefix of the JDK's own SPKI / PKCS#8 (expandedKey CHOICE) encodings for one parameter set */
        void headers(String p) throws Exception {
            if (spkiHdr.containsKey(p)) return;
            KeyPair kp = KeyPairGenerator.getInstance(p).generateKeyPair();
            byte[] pub = kp.getPublic().getEncoded(), priv = kp.getPrivate().getEncoded();
            int ekLen, skLen;
            if (p.startsWith("ML-KEM")) { int k = mlkemK(p); ekLen = 384 * k + 32; skLen = 768 * k + 96; }
            else { int[] kle = mldsaKLE(p); ekLen = 32 + 320 * kle[0]; skLen = 128 + (kle[0] + kle[1]) * (kle[2] == 2 ? 96 : 128) + 416 * kle[0]; }
            if (priv.length <= skLen) throw new IllegalStateException("JDK did not produce an expanded private key encoding (" + priv.length + " bytes)");
            spkiHdr.put(p, Arrays.copyOf(pub, pub.length - ekLen));
            pkcs8Hdr.put(p, Arrays.copyOf(priv, priv.length - skLen));
        }
        PublicKey pub(String p, byte[] raw) throws Exception {
            headers(p);
            return KeyFactory.getInstance(p).generatePublic(new X509EncodedKeySpec(cat(spkiHdr.get(p), raw)));
        }
        PrivateKey priv(String p, byte[] raw) throws Exception {
            headers(p);
            int expected = 0;
            if (p.startsWith("ML-KEM")) expected = 768 * mlkemK(p) + 96;
            if (p.startsWith("ML-DSA")) { int[] kle = mldsaKLE(p); expected = 128 + (kle[0] + kle[1]) * (kle[2] == 2 ? 96 : 128) + 416 * kle[0]; }
            if (raw.length != expected) throw new InvalidKeySpecException("wrong private key length " + raw.length);
            return KeyFactory.getInstance(p).generatePrivate(new PKCS8EncodedKeySpec(cat(pkcs8Hdr.get(p), raw)));
        }
        static byte[] tail(byte[] enc, int n) { return Arrays.copyOfRange(enc, enc.length - n, enc.length); }

        public String handle(Map<String, Object> c) throws Exception {
            String op = (String) c.get("op"), p = (String) c.get("param");
            Object id = c.get("id");
            switch (op) {
                case "mlkem.keygen": {
                    int k = mlkemK(p);
                    StrictRandom r = new StrictRandom(cat(hx(c, "d"), hx(c, "z")), "d||z");
                    KeyPairGenerator g = KeyPairGenerator.getInstance(p);
                    g.initialize(new NamedParameterSpec(p), r);
                    KeyPair kp = g.generateKeyPair(); r.requireConsumed();
                    return obj(id, "status", "ok", "ek", tail(kp.getPublic().getEncoded(), 384 * k + 32),
                               "dk", tail(kp.getPrivate().getEncoded(), 768 * k + 96), "via", "fixed SecureRandom");
                }
                case "mlkem.encap": {
                    StrictRandom r = new StrictRandom(hx(c, "m"), "m");
                    javax.crypto.KEM.Encapsulated e = javax.crypto.KEM.getInstance("ML-KEM").newEncapsulator(pub(p, hx(c, "ek")), r).encapsulate();
                    r.requireConsumed();
                    return obj(id, "status", "ok", "c", e.encapsulation(), "k", e.key().getEncoded(), "via", "fixed SecureRandom");
                }
                case "mlkem.decap": {
                    javax.crypto.KEM.Decapsulator d = javax.crypto.KEM.getInstance("ML-KEM").newDecapsulator(priv(p, hx(c, "dk")));
                    return obj(id, "status", "ok", "k", d.decapsulate(hx(c, "c")).getEncoded());
                }
                case "mlkem.ekcheck": {
                    boolean acc;
                    try {
                        javax.crypto.KEM.getInstance("ML-KEM").newEncapsulator(pub(p, hx(c, "ek"))).encapsulate();
                        acc = true;
                    } catch (InvalidKeySpecException | InvalidKeyException e) { acc = false; }
                    return obj(id, "status", "ok", "accepted", acc);
                }
                case "mlkem.dkcheck": {
                    boolean acc;
                    try {
                        javax.crypto.KEM.Decapsulator d = javax.crypto.KEM.getInstance("ML-KEM").newDecapsulator(priv(p, hx(c, "dk")));
                        d.decapsulate(new byte[d.encapsulationSize()]);
                        acc = true;
                    } catch (InvalidKeySpecException | InvalidKeyException e) { acc = false; }
                    return obj(id, "status", "ok", "accepted", acc);
                }
                case "mldsa.keygen": {
                    int[] kle = mldsaKLE(p);
                    StrictRandom r = new StrictRandom(hx(c, "seed"), "xi");
                    KeyPairGenerator g = KeyPairGenerator.getInstance(p);
                    g.initialize(new NamedParameterSpec(p), r);
                    KeyPair kp = g.generateKeyPair(); r.requireConsumed();
                    int skLen = 128 + (kle[0] + kle[1]) * (kle[2] == 2 ? 96 : 128) + 416 * kle[0];
                    return obj(id, "status", "ok", "pk", tail(kp.getPublic().getEncoded(), 32 + 320 * kle[0]),
                               "sk", tail(kp.getPrivate().getEncoded(), skLen), "via", "fixed SecureRandom");
                }
                case "mldsa.sign": {
                    mldsaChecks(c);
                    if (Boolean.TRUE.equals(c.get("deterministic")))
                        throw new Unsupported("JCA Signature(\"ML-DSA\") has no deterministic mode (always hedged from a SecureRandom)");
                    StrictRandom r = new StrictRandom(hx(c, "rnd"), "rnd");
                    Signature s = Signature.getInstance("ML-DSA");
                    s.initSign(priv(p, hx(c, "sk")), r);
                    s.update(hx(c, "message"));
                    byte[] sig = s.sign(); r.requireConsumed();
                    return obj(id, "status", "ok", "signature", sig, "via", "fixed SecureRandom");
                }
                case "mldsa.verify": {
                    mldsaChecks(c);
                    Signature s = Signature.getInstance("ML-DSA");
                    s.initVerify(pub(p, hx(c, "pk")));
                    s.update(hx(c, "message"));
                    boolean acc;
                    try { acc = s.verify(hx(c, "signature")); } catch (SignatureException e) { acc = false; }
                    return obj(id, "status", "ok", "accepted", acc);
                }
                case "lms.verify": {
                    // The JDK exposes HSS only (RFC 8554 section 6). A single LMS tree is HSS with L = 1:
                    // pub' = u32(1) || lmsPub, sig' = u32(Nspk = 0) || lmsSig (RFC 8554 6.3 / SP 800-208 5).
                    byte[] pk = hx(c, "pk");
                    PublicKey key;
                    try {
                        key = KeyFactory.getInstance("HSS/LMS").generatePublic(new X509EncodedKeySpec(hssSpki(cat(new byte[]{0, 0, 0, 1}, pk))));
                    } catch (Exception e) { throw new Unsupported("HSS/LMS KeyFactory rejected this LMS key type: " + e.getMessage()); }
                    Signature s = Signature.getInstance("HSS/LMS");
                    s.initVerify(key);
                    s.update(hx(c, "message"));
                    boolean acc;
                    try { acc = s.verify(cat(new byte[4], hx(c, "signature"))); } catch (SignatureException e) { acc = false; }
                    return obj(id, "status", "ok", "accepted", acc);
                }
            }
            throw new Unsupported("unknown op " + op);
        }
        static void mldsaChecks(Map<String, Object> c) {
            if (!"external".equals(c.get("interface")))
                throw new Unsupported("JCA has no ML-DSA.Sign_internal / external-mu API");
            if ("preHash".equals(c.get("prehash")))
                throw new Unsupported("JCA has no HashML-DSA");
            if (has(c, "context") && !((String) c.get("context")).isEmpty())
                throw new Unsupported("JCA Signature(\"ML-DSA\") has no context-string parameter (empty context only)");
        }
        /** SubjectPublicKeyInfo for id-alg-hss-lms-hashsig (1.2.840.113549.1.9.16.3.17), RFC 9708: key in BIT STRING directly */
        static byte[] hssSpki(byte[] key) {
            byte[] alg = HF.parseHex("300d060b2a864886f70d0109100311");
            byte[] bits = cat(new byte[]{0}, key);
            byte[] bs = cat(new byte[]{0x03}, derLen(bits.length), bits);
            byte[] body = cat(alg, bs);
            return cat(new byte[]{0x30}, derLen(body.length), body);
        }
        static byte[] derLen(int n) {
            if (n < 128) return new byte[]{(byte) n};
            if (n < 256) return new byte[]{(byte) 0x81, (byte) n};
            return new byte[]{(byte) 0x82, (byte) (n >> 8), (byte) n};
        }
    }

    public static void main(String[] args) throws Exception {
        String which = args.length > 0 ? args[0].toUpperCase() : "BC";
        Ops ops = which.equals("SUN") ? new SUN() : new BC();
        PrintStream out = new PrintStream(new BufferedOutputStream(new FileOutputStream(FileDescriptor.out), 1 << 16), false, StandardCharsets.UTF_8);
        out.println(obj("__meta__", "library", ops.library(), "version", ops.version()));
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8), 1 << 20);
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isBlank()) continue;
            Map<String, Object> c;
            try { c = parse(line); } catch (Exception e) { out.println(obj(null, "status", "error", "detail", "bad json: " + e)); continue; }
            String r;
            try { r = ops.handle(c); }
            catch (Unsupported u) { r = obj(c.get("id"), "status", "unsupported", "detail", u.getMessage()); }
            catch (Throwable t) { r = obj(c.get("id"), "status", "error", "detail", t.toString()); }
            out.println(r);
        }
        out.flush();
    }
}
