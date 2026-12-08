/* AWS-LC driver for the cnsa2-readiness harness. See PROTOCOL.md.
 * Reads JSON Lines on stdin, writes one JSON line per case. Never compares against expected values.
 * Build: ci/build_awslc.sh (the release tag is embedded via -DAWSLC_TAG).
 * Uses only installed public headers: openssl/evp.h (EVP_PKEY_KEM / EVP_PKEY_PQDSA),
 * openssl/experimental/kem_deterministic_api.h (deterministic ML-KEM keygen / encapsulation). */
#include <openssl/base.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/experimental/kem_deterministic_api.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef AWSLC_TAG
#define AWSLC_TAG "unknown tag (build with ci/build_awslc.sh)"
#endif

#define MAXLINE (1 << 24)

/* ---- minimal flat-JSON field extraction (inputs contain only strings, bools, no escapes) ---- */
static int jstr(const char *line, const char *key, char *out, size_t cap) {
    char pat[64]; snprintf(pat, sizeof pat, "\"%s\": \"", key);
    const char *p = strstr(line, pat);
    if (!p) { snprintf(pat, sizeof pat, "\"%s\":\"", key); p = strstr(line, pat); if (!p) return 0; }
    p += strlen(pat);
    const char *q = strchr(p, '"'); if (!q) return 0;
    size_t n = (size_t)(q - p); if (n >= cap) return 0;
    memcpy(out, p, n); out[n] = 0; return 1;
}
static unsigned char *unhex(const char *h, size_t *n) {
    size_t L = strlen(h) / 2; unsigned char *b = malloc(L + 1);
    for (size_t i = 0; i < L; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); b[i] = (unsigned char)v; }
    *n = L; return b;
}
static char *tohex(const unsigned char *b, size_t n) {
    char *h = malloc(2 * n + 1);
    for (size_t i = 0; i < n; i++) sprintf(h + 2 * i, "%02x", b[i]);
    h[2 * n] = 0; return h;
}
static void out_status(const char *id, const char *st, const char *detail) {
    printf("{\"id\":\"%s\",\"status\":\"%s\",\"detail\":\"%s\"}\n", id, st, detail);
}
static void err_detail(char *buf, size_t cap, const char *what) {
    unsigned long e = ERR_get_error();
    char eb[256] = ""; if (e) ERR_error_string_n(e, eb, sizeof eb);
    for (char *c = eb; *c; c++) if (*c == '"' || *c == '\\') *c = '\'';
    snprintf(buf, cap, "%s: %s", what, eb); ERR_clear_error();
}
static char *raw_hex(EVP_PKEY *pk, int priv) {
    size_t n = 0;
    if (!(priv ? EVP_PKEY_get_raw_private_key(pk, NULL, &n) : EVP_PKEY_get_raw_public_key(pk, NULL, &n))) return NULL;
    unsigned char *b = malloc(n);
    if (!(priv ? EVP_PKEY_get_raw_private_key(pk, b, &n) : EVP_PKEY_get_raw_public_key(pk, b, &n))) { free(b); return NULL; }
    char *h = tohex(b, n); free(b); return h;
}

static char line[MAXLINE];
static char f1[MAXLINE / 2], f2[MAXLINE / 2], f3[MAXLINE / 2];

/* ---------------- ML-KEM (EVP_PKEY_KEM) ---------------- */
static int mlkem_nid(const char *p) {
    if (!strcmp(p, "ML-KEM-512")) return NID_MLKEM512;
    if (!strcmp(p, "ML-KEM-768")) return NID_MLKEM768;
    if (!strcmp(p, "ML-KEM-1024")) return NID_MLKEM1024;
    return 0;
}

/* dkcheck: wrap the expanded dk as an RFC 9935 PKCS#8 "expandedKey" and parse it with EVP_parse_private_key,
   the route evp.h documents for importing *and validating* an ML-KEM private key of unknown provenance
   (KEM_KEY_set_raw_expanded_secret_key: FIPS 203 sec. 7.3 hash check); then EVP_PKEY_check (pair-wise test). */
static int mlkem_dk_accepted(int nid, const unsigned char *dk, size_t n) {
    CBB cbb, pki, alg, outer, inner; uint8_t *der = NULL; size_t dlen = 0; int acc = 0;
    if (!CBB_init(&cbb, n + 64) || !CBB_add_asn1(&cbb, &pki, CBS_ASN1_SEQUENCE) ||
        !CBB_add_asn1_uint64(&pki, 0) || !CBB_add_asn1(&pki, &alg, CBS_ASN1_SEQUENCE) ||
        !OBJ_nid2cbb(&alg, nid) || !CBB_add_asn1(&pki, &outer, CBS_ASN1_OCTETSTRING) ||
        !CBB_add_asn1(&outer, &inner, CBS_ASN1_OCTETSTRING) || !CBB_add_bytes(&inner, dk, n) ||
        !CBB_finish(&cbb, &der, &dlen)) { CBB_cleanup(&cbb); return -1; }
    CBS cbs; CBS_init(&cbs, der, dlen);
    EVP_PKEY *pk = EVP_parse_private_key(&cbs);
    if (pk && CBS_len(&cbs) == 0) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
        acc = c && EVP_PKEY_check(c) == 1;
        EVP_PKEY_CTX_free(c);
    }
    EVP_PKEY_free(pk); OPENSSL_free(der); ERR_clear_error();
    return acc;
}

static void do_mlkem(const char *id, const char *op, const char *param) {
    char detail[512]; size_t n1, n2;
    int nid = mlkem_nid(param);
    if (!nid) { out_status(id, "unsupported", "unknown ML-KEM parameter set"); return; }
    if (!strcmp(op, "mlkem.keygen")) {
        /* EVP_PKEY_keygen_deterministic: seed = d || z (64 bytes) */
        char d[80] = "", z[80] = "", seedh[160]; jstr(line, "d", d, sizeof d); jstr(line, "z", z, sizeof z);
        snprintf(seedh, sizeof seedh, "%s%s", d, z);
        unsigned char *seed = unhex(seedh, &n1);
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL); EVP_PKEY *pk = NULL;
        if (!c || !EVP_PKEY_CTX_kem_set_params(c, nid) || !EVP_PKEY_keygen_init(c) ||
            !EVP_PKEY_keygen_deterministic(c, &pk, seed, &n1)) {
            err_detail(detail, sizeof detail, "EVP_PKEY_keygen_deterministic"); out_status(id, "error", detail);
        } else {
            char *ek = raw_hex(pk, 0), *dk = raw_hex(pk, 1);
            if (ek && dk) printf("{\"id\":\"%s\",\"status\":\"ok\",\"ek\":\"%s\",\"dk\":\"%s\"}\n", id, ek, dk);
            else { err_detail(detail, sizeof detail, "EVP_PKEY_get_raw_public_key/private_key"); out_status(id, "error", detail); }
            free(ek); free(dk);
        }
        EVP_PKEY_free(pk); EVP_PKEY_CTX_free(c); free(seed);
    } else if (!strcmp(op, "mlkem.encap")) {
        jstr(line, "ek", f1, sizeof f1); jstr(line, "m", f2, sizeof f2);
        unsigned char *ek = unhex(f1, &n1), *m = unhex(f2, &n2);
        EVP_PKEY *pk = EVP_PKEY_kem_new_raw_public_key(nid, ek, n1);
        if (!pk) { err_detail(detail, sizeof detail, "EVP_PKEY_kem_new_raw_public_key"); out_status(id, "error", detail); }
        else {
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
            size_t cl = 0, kl = 0, sl = 0;
            if (!c || !EVP_PKEY_encapsulate_deterministic(c, NULL, &cl, NULL, &kl, NULL, &sl)) {
                err_detail(detail, sizeof detail, "EVP_PKEY_encapsulate_deterministic (size)"); out_status(id, "error", detail);
            } else {
                unsigned char *ct = malloc(cl), *k = malloc(kl); sl = n2;
                if (!EVP_PKEY_encapsulate_deterministic(c, ct, &cl, k, &kl, m, &sl)) {
                    err_detail(detail, sizeof detail, "EVP_PKEY_encapsulate_deterministic"); out_status(id, "error", detail);
                } else {
                    char *hc = tohex(ct, cl), *hk = tohex(k, kl);
                    printf("{\"id\":\"%s\",\"status\":\"ok\",\"c\":\"%s\",\"k\":\"%s\"}\n", id, hc, hk);
                    free(hc); free(hk);
                }
                free(ct); free(k);
            }
            EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
        }
        free(ek); free(m);
    } else if (!strcmp(op, "mlkem.decap")) {
        jstr(line, "dk", f1, sizeof f1); jstr(line, "c", f2, sizeof f2);
        unsigned char *dk = unhex(f1, &n1), *ct = unhex(f2, &n2);
        EVP_PKEY *pk = EVP_PKEY_kem_new_raw_secret_key(nid, dk, n1);
        if (!pk) { err_detail(detail, sizeof detail, "EVP_PKEY_kem_new_raw_secret_key"); out_status(id, "error", detail); }
        else {
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL); size_t kl = 0;
            if (!c || !EVP_PKEY_decapsulate(c, NULL, &kl, ct, n2)) {
                err_detail(detail, sizeof detail, "EVP_PKEY_decapsulate (size)"); out_status(id, "error", detail);
            } else {
                unsigned char *k = malloc(kl);
                if (!EVP_PKEY_decapsulate(c, k, &kl, ct, n2)) { err_detail(detail, sizeof detail, "EVP_PKEY_decapsulate"); out_status(id, "error", detail); }
                else { char *hk = tohex(k, kl); printf("{\"id\":\"%s\",\"status\":\"ok\",\"k\":\"%s\"}\n", id, hk); free(hk); }
                free(k);
            }
            EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
        }
        free(dk); free(ct);
    } else if (!strcmp(op, "mlkem.ekcheck")) {
        /* accepted == EVP_PKEY_kem_new_raw_public_key succeeds AND EVP_PKEY_public_check == 1
           (the raw import itself only checks the length; public_check does the FIPS 203 modulus check) */
        jstr(line, "ek", f1, sizeof f1);
        unsigned char *b = unhex(f1, &n1);
        EVP_PKEY *pk = EVP_PKEY_kem_new_raw_public_key(nid, b, n1);
        int acc = 0;
        if (pk) { EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL); acc = c && EVP_PKEY_public_check(c) == 1; EVP_PKEY_CTX_free(c); }
        EVP_PKEY_free(pk); ERR_clear_error();
        printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, acc ? "true" : "false");
        free(b);
    } else { /* mlkem.dkcheck */
        jstr(line, "dk", f1, sizeof f1);
        unsigned char *b = unhex(f1, &n1);
        int acc = mlkem_dk_accepted(nid, b, n1);
        if (acc < 0) out_status(id, "error", "could not build PKCS#8 wrapper (CBB)");
        else printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, acc ? "true" : "false");
        free(b);
    }
}

/* ---------------- ML-DSA (EVP_PKEY_PQDSA) ---------------- */
static int mldsa_nid(const char *p) {
    if (!strcmp(p, "ML-DSA-44")) return NID_MLDSA44;
    if (!strcmp(p, "ML-DSA-65")) return NID_MLDSA65;
    if (!strcmp(p, "ML-DSA-87")) return NID_MLDSA87;
    return 0;
}
static const char *NO_SIGN =
    "AWS-LC ML-DSA signing (EVP_DigestSign / EVP_PKEY_sign with external mu) is randomized only: no public API "
    "takes rnd or selects the deterministic variant, so outputs cannot be checked against fixed vectors";

static void do_mldsa(const char *id, const char *op, const char *param) {
    char detail[512]; size_t n1;
    int nid = mldsa_nid(param);
    if (!nid) { out_status(id, "unsupported", "unknown ML-DSA parameter set"); return; }
    if (!strcmp(op, "mldsa.keygen")) {
        /* EVP_PKEY_pqdsa_new_raw_private_key with a 32-byte seed runs ML-DSA.KeyGen_internal(xi) */
        jstr(line, "seed", f1, sizeof f1); unsigned char *seed = unhex(f1, &n1);
        EVP_PKEY *pk = EVP_PKEY_pqdsa_new_raw_private_key(nid, seed, n1);
        if (!pk) { err_detail(detail, sizeof detail, "EVP_PKEY_pqdsa_new_raw_private_key(seed)"); out_status(id, "error", detail); }
        else {
            char *p = raw_hex(pk, 0), *s = raw_hex(pk, 1);
            if (p && s) printf("{\"id\":\"%s\",\"status\":\"ok\",\"pk\":\"%s\",\"sk\":\"%s\"}\n", id, p, s);
            else { err_detail(detail, sizeof detail, "EVP_PKEY_get_raw_public_key/private_key"); out_status(id, "error", detail); }
            free(p); free(s); EVP_PKEY_free(pk);
        }
        free(seed); return;
    }
    if (!strcmp(op, "mldsa.sign")) { out_status(id, "unsupported", NO_SIGN); return; }
    /* mldsa.verify */
    char iface[32] = "", pre[32] = "", ctxh[1024] = "";
    jstr(line, "interface", iface, sizeof iface); jstr(line, "prehash", pre, sizeof pre); jstr(line, "context", ctxh, sizeof ctxh);
    int hasmu = jstr(line, "mu", f2, sizeof f2);
    if (!hasmu) jstr(line, "message", f2, sizeof f2);
    if (!strcmp(pre, "preHash")) {
        out_status(id, "unsupported", "HashML-DSA not exposed: for ML-DSA, EVP_DigestSign/Verify ignore the digest type (pure mode) and EVP_PKEY_sign/verify take an external mu");
        return;
    }
    if (!strcmp(iface, "internal") && !hasmu) {
        out_status(id, "unsupported", "Verify_internal on a raw M' not exposed (only pure ML-DSA with context via EVP_DigestVerify and external mu via EVP_PKEY_verify)");
        return;
    }
    size_t npk, nmsg, nsig, nctx;
    jstr(line, "pk", f1, sizeof f1); jstr(line, "signature", f3, sizeof f3);
    unsigned char *pkb = unhex(f1, &npk), *msg = unhex(f2, &nmsg), *sig = unhex(f3, &nsig), *cs = unhex(ctxh, &nctx);
    int ok = 0;
    /* a public key the library refuses to import, or a context it refuses, is a rejection for verify */
    EVP_PKEY *pk = EVP_PKEY_pqdsa_new_raw_public_key(nid, pkb, npk);
    if (pk && hasmu) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
        ok = c && EVP_PKEY_verify_init(c) == 1 && EVP_PKEY_verify(c, sig, nsig, msg, nmsg) == 1;
        EVP_PKEY_CTX_free(c);
    } else if (pk) {
        EVP_MD_CTX *m = EVP_MD_CTX_new(); EVP_PKEY_CTX *pc = NULL;
        ok = m && EVP_DigestVerifyInit(m, &pc, NULL, NULL, pk) == 1 &&
             (nctx == 0 || EVP_PKEY_CTX_set1_signature_context_string(pc, cs, nctx) == 1) &&
             EVP_DigestVerify(m, sig, nsig, msg, nmsg) == 1;
        EVP_MD_CTX_free(m);
    }
    EVP_PKEY_free(pk); ERR_clear_error();
    printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, ok ? "true" : "false");
    free(pkb); free(msg); free(sig); free(cs);
}

int main(void) {
    printf("{\"id\":\"__meta__\",\"library\":\"awslc\",\"version\":\"AWS-LC %s (%s)\"}\n", AWSLC_VERSION_NUMBER_STRING, AWSLC_TAG);
    fflush(stdout);
    char id[128], op[64], param[96];
    while (fgets(line, sizeof line, stdin)) {
        if (!jstr(line, "id", id, sizeof id) || !jstr(line, "op", op, sizeof op)) continue;
        param[0] = 0; jstr(line, "param", param, sizeof param);
        if (!strcmp(op, "mlkem.keygen") || !strcmp(op, "mlkem.encap") || !strcmp(op, "mlkem.decap") ||
            !strcmp(op, "mlkem.ekcheck") || !strcmp(op, "mlkem.dkcheck"))
            do_mlkem(id, op, param);
        else if (!strcmp(op, "mldsa.keygen") || !strcmp(op, "mldsa.sign") || !strcmp(op, "mldsa.verify"))
            do_mldsa(id, op, param);
        else if (!strcmp(op, "lms.verify"))
            out_status(id, "unsupported", "AWS-LC exposes no LMS/HSS API");
        else
            out_status(id, "unsupported", "unknown op");
        fflush(stdout);
    }
    return 0;
}
