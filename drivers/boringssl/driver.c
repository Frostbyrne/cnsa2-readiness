/* BoringSSL driver for the cnsa2-readiness harness. See PROTOCOL.md.
 * Reads JSON Lines on stdin, writes one JSON line per case. Never compares against expected values.
 * Build: ci/build_boringssl.sh (the commit hash is embedded via -DBORINGSSL_COMMIT).
 * Uses only installed public headers (include/openssl/{mlkem,mldsa,evp,bytestring}.h). */
#include <openssl/base.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mldsa.h>
#include <openssl/mlkem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef BORINGSSL_COMMIT
#define BORINGSSL_COMMIT "unknown-commit (build with ci/build_boringssl.sh)"
#endif
#define STR2(x) #x
#define STR(x) STR2(x)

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

static char line[MAXLINE];
static char f1[MAXLINE / 2], f2[MAXLINE / 2], f3[MAXLINE / 2];

/* ---------------- ML-KEM ---------------- */
static const char *NO_MLKEM512 = "BoringSSL implements only ML-KEM-768 and ML-KEM-1024 (no ML-KEM-512 in mlkem.h / evp.h)";
static const char *NO_EXPANDED_DK =
    "BoringSSL's public API accepts ML-KEM private keys only as the 64-byte seed d||z "
    "(MLKEM*_private_key_from_seed / EVP_PKEY_from_private_seed); no public function imports an expanded FIPS 203 dk";

static void do_mlkem(const char *id, const char *op, const char *param) {
    char detail[512]; size_t n1, n2;
    int is768 = !strcmp(param, "ML-KEM-768"), is1024 = !strcmp(param, "ML-KEM-1024");
    if (!is768 && !is1024) {
        out_status(id, "unsupported", !strcmp(param, "ML-KEM-512") ? NO_MLKEM512 : "unknown ML-KEM parameter set");
        return;
    }
    const EVP_PKEY_ALG *alg = is768 ? EVP_pkey_ml_kem_768() : EVP_pkey_ml_kem_1024();
    const EVP_KEM *kem = is768 ? EVP_kem_ml_kem_768() : EVP_kem_ml_kem_1024();
    if (!strcmp(op, "mlkem.keygen")) {
        /* FIPS 203 ML-KEM.KeyGen_internal(d, z) == key from the 64-byte seed d||z */
        char d[80] = "", z[80] = "", seedh[160]; jstr(line, "d", d, sizeof d); jstr(line, "z", z, sizeof z);
        snprintf(seedh, sizeof seedh, "%s%s", d, z);
        unsigned char *seed = unhex(seedh, &n1);
        EVP_PKEY *pk = EVP_PKEY_from_private_seed(alg, seed, n1);
        if (!pk) { err_detail(detail, sizeof detail, "EVP_PKEY_from_private_seed"); out_status(id, "error", detail); }
        else {
            unsigned char ek[MLKEM1024_PUBLIC_KEY_BYTES], sd[MLKEM_SEED_BYTES];
            size_t el = sizeof ek, sl = sizeof sd;
            if (!EVP_PKEY_get_raw_public_key(pk, ek, &el) || !EVP_PKEY_get_private_seed(pk, sd, &sl)) {
                err_detail(detail, sizeof detail, "EVP_PKEY_get_raw_public_key/get_private_seed"); out_status(id, "error", detail);
            } else {
                /* expanded dk is not exportable: report the seed form (harness records "seed-only") */
                char *he = tohex(ek, el), *hs = tohex(sd, sl);
                printf("{\"id\":\"%s\",\"status\":\"ok\",\"ek\":\"%s\",\"dk_seed\":\"%s\"}\n", id, he, hs);
                free(he); free(hs);
            }
            EVP_PKEY_free(pk);
        }
        free(seed);
    } else if (!strcmp(op, "mlkem.encap")) {
        jstr(line, "ek", f1, sizeof f1); jstr(line, "m", f2, sizeof f2);
        unsigned char *ek = unhex(f1, &n1), *m = unhex(f2, &n2);
        EVP_PKEY *pk = EVP_PKEY_from_raw_public_key(alg, ek, n1);
        if (!pk) { err_detail(detail, sizeof detail, "EVP_PKEY_from_raw_public_key"); out_status(id, "error", detail); }
        else {
            size_t cl = EVP_KEM_ciphertext_len(kem), kl = EVP_KEM_secret_len(kem);
            unsigned char *ct = malloc(cl), *k = malloc(kl);
            if (!EVP_KEM_encap_external_entropy_for_testing(kem, ct, cl, k, kl, pk, m, n2)) {
                err_detail(detail, sizeof detail, "EVP_KEM_encap_external_entropy_for_testing"); out_status(id, "error", detail);
            } else {
                char *hc = tohex(ct, cl), *hk = tohex(k, kl);
                printf("{\"id\":\"%s\",\"status\":\"ok\",\"c\":\"%s\",\"k\":\"%s\"}\n", id, hc, hk);
                free(hc); free(hk);
            }
            free(ct); free(k); EVP_PKEY_free(pk);
        }
        free(ek); free(m);
    } else if (!strcmp(op, "mlkem.ekcheck")) {
        /* accepted == MLKEM*_parse_public_key succeeds (it performs the FIPS 203 modulus check) */
        jstr(line, "ek", f1, sizeof f1);
        unsigned char *b = unhex(f1, &n1);
        CBS cbs; CBS_init(&cbs, b, n1);
        int ok;
        if (is768) { struct MLKEM768_public_key k; ok = MLKEM768_parse_public_key(&k, &cbs); }
        else { struct MLKEM1024_public_key k; ok = MLKEM1024_parse_public_key(&k, &cbs); }
        ERR_clear_error();
        printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, ok ? "true" : "false");
        free(b);
    } else { /* mlkem.decap, mlkem.dkcheck: both need an expanded dk */
        out_status(id, "unsupported", NO_EXPANDED_DK);
    }
}

/* ---------------- ML-DSA ---------------- */
static const char *NO_SIGN =
    "BoringSSL ML-DSA signing is randomized only (MLDSA*_sign / _sign_message_representative take no rnd and "
    "have no deterministic mode) and private keys can only be built from the 32-byte seed (no import of an "
    "expanded FIPS 204 sk)";

#define MLDSA_VERIFY(N)                                                                                   \
    {                                                                                                     \
        struct MLDSA##N##_public_key k; CBS cbs; CBS_init(&cbs, pkb, npk);                                \
        if (!MLDSA##N##_parse_public_key(&k, &cbs)) ok = 0;                                               \
        else if (hasmu) ok = nmsg == MLDSA_MU_BYTES &&                                                    \
                             MLDSA##N##_verify_message_representative(&k, sig, nsig, msg);                \
        else ok = MLDSA##N##_verify(&k, sig, nsig, msg, nmsg, cs, nctx);                                  \
    }

static void do_mldsa(const char *id, const char *op, const char *param) {
    char detail[512]; size_t n1;
    int lvl = !strcmp(param, "ML-DSA-44") ? 44 : !strcmp(param, "ML-DSA-65") ? 65 : !strcmp(param, "ML-DSA-87") ? 87 : 0;
    if (!lvl) { out_status(id, "unsupported", "unknown ML-DSA parameter set"); return; }
    if (!strcmp(op, "mldsa.keygen")) {
        const EVP_PKEY_ALG *alg = lvl == 44 ? EVP_pkey_ml_dsa_44() : lvl == 65 ? EVP_pkey_ml_dsa_65() : EVP_pkey_ml_dsa_87();
        jstr(line, "seed", f1, sizeof f1); unsigned char *seed = unhex(f1, &n1);
        EVP_PKEY *pk = EVP_PKEY_from_private_seed(alg, seed, n1);
        if (!pk) { err_detail(detail, sizeof detail, "EVP_PKEY_from_private_seed"); out_status(id, "error", detail); }
        else {
            static unsigned char pub[4096]; unsigned char sd[MLDSA_SEED_BYTES];
            size_t pl = sizeof pub, sl = sizeof sd;
            if (!EVP_PKEY_get_raw_public_key(pk, pub, &pl) || !EVP_PKEY_get_private_seed(pk, sd, &sl)) {
                err_detail(detail, sizeof detail, "EVP_PKEY_get_raw_public_key/get_private_seed"); out_status(id, "error", detail);
            } else {
                /* expanded sk is not exportable: report the seed form (harness records "seed-only") */
                char *hp = tohex(pub, pl), *hs = tohex(sd, sl);
                printf("{\"id\":\"%s\",\"status\":\"ok\",\"pk\":\"%s\",\"sk_seed\":\"%s\"}\n", id, hp, hs);
                free(hp); free(hs);
            }
            EVP_PKEY_free(pk);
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
        out_status(id, "unsupported", "HashML-DSA not implemented (BoringSSL's MLDSA*_prehash_* API computes the pure ML-DSA mu, not HashML-DSA)");
        return;
    }
    if (!strcmp(iface, "internal") && !hasmu) {
        out_status(id, "unsupported", "Verify_internal on a raw M' not exposed (only external/context verify and verify of an external mu via MLDSA*_verify_message_representative)");
        return;
    }
    size_t npk, nmsg, nsig, nctx;
    jstr(line, "pk", f1, sizeof f1); jstr(line, "signature", f3, sizeof f3);
    unsigned char *pkb = unhex(f1, &npk), *msg = unhex(f2, &nmsg), *sig = unhex(f3, &nsig), *cs = unhex(ctxh, &nctx);
    int ok = 0;
    /* a public key the library refuses to parse is a rejection for verify */
    if (lvl == 44) MLDSA_VERIFY(44) else if (lvl == 65) MLDSA_VERIFY(65) else MLDSA_VERIFY(87)
    ERR_clear_error();
    printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, ok == 1 ? "true" : "false");
    free(pkb); free(msg); free(sig); free(cs);
}

int main(void) {
    printf("{\"id\":\"__meta__\",\"library\":\"boringssl\",\"version\":\"BoringSSL %s (BORINGSSL_API_VERSION %s)\"}\n",
           BORINGSSL_COMMIT, STR(BORINGSSL_API_VERSION));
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
            out_status(id, "unsupported", "BoringSSL has no LMS/HSS implementation");
        else
            out_status(id, "unsupported", "unknown op");
        fflush(stdout);
    }
    return 0;
}
