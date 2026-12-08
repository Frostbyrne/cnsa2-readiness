/* wolfSSL / wolfCrypt driver for the cnsa2-readiness harness. See PROTOCOL.md.
 * Reads JSON Lines on stdin, writes one JSON line per case. Never compares against expected values.
 * Build: ci/build_wolfssl.sh (configure flags are embedded via -DWOLFSSL_CFG_SUMMARY). */
#include <wolfssl/options.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/wc_lms.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef WOLFSSL_CFG_SUMMARY
#define WOLFSSL_CFG_SUMMARY "configure flags unknown (build with ci/build_wolfssl.sh)"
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
static int jbool(const char *line, const char *key, int *v) {
    char pat[64]; snprintf(pat, sizeof pat, "\"%s\": ", key);
    const char *p = strstr(line, pat);
    if (!p) { snprintf(pat, sizeof pat, "\"%s\":", key); p = strstr(line, pat); if (!p) return 0; }
    p += strlen(pat);
    if (!strncmp(p, "true", 4)) { *v = 1; return 1; }
    if (!strncmp(p, "false", 5)) { *v = 0; return 1; }
    return 0;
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
static void werr(char *buf, size_t cap, const char *what, int ret) {
    const char *s = wc_GetErrorString(ret);
    snprintf(buf, cap, "%s: wolfCrypt error %d (%s)", what, ret, s ? s : "?");
    for (char *c = buf; *c; c++) if (*c == '"' || *c == '\\') *c = '\'';
}

static int mlkem_type(const char *p) {
    if (!strcmp(p, "ML-KEM-512")) return WC_ML_KEM_512;
    if (!strcmp(p, "ML-KEM-768")) return WC_ML_KEM_768;
    if (!strcmp(p, "ML-KEM-1024")) return WC_ML_KEM_1024;
    return -1;
}
static int mldsa_level(const char *p) {
    if (!strcmp(p, "ML-DSA-44")) return WC_ML_DSA_44;
    if (!strcmp(p, "ML-DSA-65")) return WC_ML_DSA_65;
    if (!strcmp(p, "ML-DSA-87")) return WC_ML_DSA_87;
    return -1;
}
static int hash_type(const char *h) {
    static const struct { const char *n; int t; } m[] = {
        {"SHA2-224", WC_HASH_TYPE_SHA224}, {"SHA2-256", WC_HASH_TYPE_SHA256},
        {"SHA2-384", WC_HASH_TYPE_SHA384}, {"SHA2-512", WC_HASH_TYPE_SHA512},
        {"SHA2-512/224", WC_HASH_TYPE_SHA512_224}, {"SHA2-512/256", WC_HASH_TYPE_SHA512_256},
        {"SHA3-224", WC_HASH_TYPE_SHA3_224}, {"SHA3-256", WC_HASH_TYPE_SHA3_256},
        {"SHA3-384", WC_HASH_TYPE_SHA3_384}, {"SHA3-512", WC_HASH_TYPE_SHA3_512},
        {"SHAKE-128", WC_HASH_TYPE_SHAKE128}, {"SHAKE-256", WC_HASH_TYPE_SHAKE256} };
    for (size_t i = 0; i < sizeof m / sizeof m[0]; i++) if (!strcmp(h, m[i].n)) return m[i].t;
    return -1;
}

/* ACVP "LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W1" -> enum wc_LmsParm (single tree, L=1) */
static int lms_parm(const char *p) {
    static const struct { const char *n; int v; } m[] = {
        {"LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W1", WC_LMS_PARM_L1_H5_W1},
        {"LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W2", WC_LMS_PARM_L1_H5_W2},
        {"LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W4", WC_LMS_PARM_L1_H5_W4},
        {"LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8", WC_LMS_PARM_L1_H5_W8},
        {"LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W1", WC_LMS_PARM_L1_H10_W1},
        {"LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W2", WC_LMS_PARM_L1_H10_W2},
        {"LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", WC_LMS_PARM_L1_H10_W4},
        {"LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8", WC_LMS_PARM_L1_H10_W8},
#ifdef WOLFSSL_LMS_SHA256_192
        {"LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W1", WC_LMS_PARM_SHA256_192_L1_H5_W1},
        {"LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W2", WC_LMS_PARM_SHA256_192_L1_H5_W2},
        {"LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W4", WC_LMS_PARM_SHA256_192_L1_H5_W4},
        {"LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W8", WC_LMS_PARM_SHA256_192_L1_H5_W8},
        {"LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W1", WC_LMS_PARM_SHA256_192_L1_H10_W1},
        {"LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W2", WC_LMS_PARM_SHA256_192_L1_H10_W2},
        {"LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W4", WC_LMS_PARM_SHA256_192_L1_H10_W4},
        {"LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W8", WC_LMS_PARM_SHA256_192_L1_H10_W8},
#endif
    };
    for (size_t i = 0; i < sizeof m / sizeof m[0]; i++) if (!strcmp(p, m[i].n)) return m[i].v;
    return -1;
}

static char line[MAXLINE];
static char f1[MAXLINE / 2], f2[MAXLINE / 2], f3[MAXLINE / 2];

static void do_mlkem(const char *id, const char *op, const char *param) {
    char detail[512]; size_t n1, n2; int ret;
    int type = mlkem_type(param);
    if (type < 0) { out_status(id, "unsupported", "unknown ML-KEM parameter set"); return; }
    MlKemKey key;
    if ((ret = wc_MlKemKey_Init(&key, type, NULL, INVALID_DEVID)) != 0) {
        werr(detail, sizeof detail, "wc_MlKemKey_Init", ret); out_status(id, "error", detail); return;
    }
    if (!strcmp(op, "mlkem.keygen")) {
        char d[80] = "", z[80] = "", seedh[160]; jstr(line, "d", d, sizeof d); jstr(line, "z", z, sizeof z);
        snprintf(seedh, sizeof seedh, "%s%s", d, z);
        unsigned char *seed = unhex(seedh, &n1);
        word32 pl = 0, sl = 0;
        if ((ret = wc_MlKemKey_MakeKeyWithRandom(&key, seed, (int)n1)) != 0) {
            werr(detail, sizeof detail, "wc_MlKemKey_MakeKeyWithRandom", ret); out_status(id, "error", detail);
        } else if (wc_MlKemKey_PublicKeySize(&key, &pl) || wc_MlKemKey_PrivateKeySize(&key, &sl)) {
            out_status(id, "error", "key size query failed");
        } else {
            unsigned char *ek = malloc(pl), *dk = malloc(sl);
            if ((ret = wc_MlKemKey_EncodePublicKey(&key, ek, pl)) != 0 ||
                (ret = wc_MlKemKey_EncodePrivateKey(&key, dk, sl)) != 0) {
                werr(detail, sizeof detail, "wc_MlKemKey_Encode*", ret); out_status(id, "error", detail);
            } else {
                char *he = tohex(ek, pl), *hd = tohex(dk, sl);
                printf("{\"id\":\"%s\",\"status\":\"ok\",\"ek\":\"%s\",\"dk\":\"%s\"}\n", id, he, hd);
                free(he); free(hd);
            }
            free(ek); free(dk);
        }
        free(seed);
    } else if (!strcmp(op, "mlkem.encap")) {
        jstr(line, "ek", f1, sizeof f1); jstr(line, "m", f2, sizeof f2);
        unsigned char *ek = unhex(f1, &n1), *m = unhex(f2, &n2);
        word32 cl = 0, kl = 0;
        if ((ret = wc_MlKemKey_DecodePublicKey(&key, ek, (word32)n1)) != 0) {
            werr(detail, sizeof detail, "wc_MlKemKey_DecodePublicKey", ret); out_status(id, "error", detail);
        } else if (wc_MlKemKey_CipherTextSize(&key, &cl) || wc_MlKemKey_SharedSecretSize(&key, &kl)) {
            out_status(id, "error", "size query failed");
        } else {
            unsigned char *ct = malloc(cl), *k = malloc(kl);
            if ((ret = wc_MlKemKey_EncapsulateWithRandom(&key, ct, k, m, (int)n2)) != 0) {
                werr(detail, sizeof detail, "wc_MlKemKey_EncapsulateWithRandom", ret); out_status(id, "error", detail);
            } else {
                char *hc = tohex(ct, cl), *hk = tohex(k, kl);
                printf("{\"id\":\"%s\",\"status\":\"ok\",\"c\":\"%s\",\"k\":\"%s\"}\n", id, hc, hk);
                free(hc); free(hk);
            }
            free(ct); free(k);
        }
        free(ek); free(m);
    } else if (!strcmp(op, "mlkem.decap")) {
        jstr(line, "dk", f1, sizeof f1); jstr(line, "c", f2, sizeof f2);
        unsigned char *dk = unhex(f1, &n1), *ct = unhex(f2, &n2);
        word32 kl = 0;
        if ((ret = wc_MlKemKey_DecodePrivateKey(&key, dk, (word32)n1)) != 0) {
            werr(detail, sizeof detail, "wc_MlKemKey_DecodePrivateKey", ret); out_status(id, "error", detail);
        } else if (wc_MlKemKey_SharedSecretSize(&key, &kl)) {
            out_status(id, "error", "size query failed");
        } else {
            unsigned char *k = malloc(kl);
            if ((ret = wc_MlKemKey_Decapsulate(&key, k, ct, (word32)n2)) != 0) {
                werr(detail, sizeof detail, "wc_MlKemKey_Decapsulate", ret); out_status(id, "error", detail);
            } else {
                char *hk = tohex(k, kl);
                printf("{\"id\":\"%s\",\"status\":\"ok\",\"k\":\"%s\"}\n", id, hk); free(hk);
            }
            free(k);
        }
        free(dk); free(ct);
    } else { /* ekcheck / dkcheck: accepted == the library's decode (import) succeeded */
        int isek = !strcmp(op, "mlkem.ekcheck");
        jstr(line, isek ? "ek" : "dk", f1, sizeof f1);
        unsigned char *b = unhex(f1, &n1);
        ret = isek ? wc_MlKemKey_DecodePublicKey(&key, b, (word32)n1)
                   : wc_MlKemKey_DecodePrivateKey(&key, b, (word32)n1);
        printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, ret == 0 ? "true" : "false");
        free(b);
    }
    wc_MlKemKey_Free(&key);
}

static void do_mldsa(const char *id, const char *op, const char *param) {
    char detail[512]; size_t n1, n2, n3; int ret;
    int level = mldsa_level(param);
    if (level < 0) { out_status(id, "unsupported", "unknown ML-DSA parameter set"); return; }
    wc_MlDsaKey key;
    if ((ret = wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID)) != 0 || (ret = wc_MlDsaKey_SetParams(&key, (byte)level)) != 0) {
        werr(detail, sizeof detail, "wc_MlDsaKey_Init/SetParams", ret); out_status(id, "error", detail); return;
    }
    if (!strcmp(op, "mldsa.keygen")) {
        jstr(line, "seed", f1, sizeof f1); unsigned char *seed = unhex(f1, &n1);
        if (n1 != 32) out_status(id, "error", "seed must be 32 bytes");
        else if ((ret = wc_MlDsaKey_MakeKeyFromSeed(&key, seed)) != 0) {
            werr(detail, sizeof detail, "wc_MlDsaKey_MakeKeyFromSeed", ret); out_status(id, "error", detail);
        } else {
            static unsigned char pk[8192], sk[8192]; word32 pl = sizeof pk, sl = sizeof sk;
            if ((ret = wc_MlDsaKey_ExportPubRaw(&key, pk, &pl)) != 0 || (ret = wc_MlDsaKey_ExportPrivRaw(&key, sk, &sl)) != 0) {
                werr(detail, sizeof detail, "wc_MlDsaKey_Export*Raw", ret); out_status(id, "error", detail);
            } else {
                char *hp = tohex(pk, pl), *hs = tohex(sk, sl);
                printf("{\"id\":\"%s\",\"status\":\"ok\",\"pk\":\"%s\",\"sk\":\"%s\"}\n", id, hp, hs);
                free(hp); free(hs);
            }
        }
        free(seed); wc_MlDsaKey_Free(&key); return;
    }
    int sign = !strcmp(op, "mldsa.sign");
    char iface[32] = "", pre[32] = "", halg[32] = "", ctxh[1024] = "";
    jstr(line, "interface", iface, sizeof iface); jstr(line, "prehash", pre, sizeof pre);
    jstr(line, "hashAlg", halg, sizeof halg); jstr(line, "context", ctxh, sizeof ctxh);
    int hasmu = jstr(line, "mu", f2, sizeof f2);
    if (!hasmu) jstr(line, "message", f2, sizeof f2);
    jstr(line, sign ? "sk" : "pk", f1, sizeof f1);
    unsigned char *kb = unhex(f1, &n1), *msg = unhex(f2, &n2);
    size_t nctx = 0; unsigned char *cs = unhex(ctxh, &nctx);
    int internal = !strcmp(iface, "internal"), prehash = !strcmp(pre, "preHash");
    int ht = -1;
    unsigned char hbuf[WC_MAX_DIGEST_SIZE]; int hl = 0;
    unsigned char rnd[32] = {0};
    ret = sign ? wc_MlDsaKey_ImportPrivRaw(&key, kb, (word32)n1) : wc_MlDsaKey_ImportPubRaw(&key, kb, (word32)n1);
    if (ret != 0) {
        werr(detail, sizeof detail, sign ? "wc_MlDsaKey_ImportPrivRaw" : "wc_MlDsaKey_ImportPubRaw", ret);
        /* a public key the library refuses to import is a rejection for verify */
        if (sign) out_status(id, "error", detail);
        else printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":false}\n", id);
        goto done;
    }
    if (nctx > 255) { out_status(id, "error", "context longer than 255 bytes"); goto done; }
    if (prehash) {
        ht = hash_type(halg);
        if (ht < 0) { out_status(id, "unsupported", "unknown hashAlg"); goto done; }
        hl = wc_HashGetDigestSize((enum wc_HashType)ht);
        if (hl <= 0 || (ret = wc_Hash((enum wc_HashType)ht, msg, (word32)n2, hbuf, (word32)hl)) != 0) {
            snprintf(detail, sizeof detail, "HashML-DSA: wolfCrypt wc_Hash does not provide %s in this build", halg);
            out_status(id, "unsupported", detail); goto done;
        }
    }
    if (sign) {
        int det = 0; jbool(line, "deterministic", &det);
        if (!det) { jstr(line, "rnd", f3, sizeof f3); unsigned char *r = unhex(f3, &n3);
            if (n3 != 32) { free(r); out_status(id, "error", "rnd must be 32 bytes"); goto done; }
            memcpy(rnd, r, 32); free(r); }
        /* deterministic: FIPS 204 rnd = {0}^32 */
        static unsigned char sig[8192]; word32 sl = sizeof sig; const char *fn;
        if (internal && hasmu) { fn = "wc_MlDsaKey_SignMuWithSeed"; ret = wc_MlDsaKey_SignMuWithSeed(&key, sig, &sl, msg, (word32)n2, rnd); }
        else if (internal) {
#ifdef WOLFSSL_MLDSA_NO_CTX
            fn = "wc_MlDsaKey_SignWithSeed"; ret = wc_MlDsaKey_SignWithSeed(&key, sig, &sl, msg, (word32)n2, rnd);
#else
            out_status(id, "unsupported", "Sign_internal on M' needs wc_MlDsaKey_SignWithSeed (build with --enable-mldsa=...,no-ctx)"); goto done;
#endif
        } else if (prehash) { fn = "wc_MlDsaKey_SignCtxHashWithSeed"; ret = wc_MlDsaKey_SignCtxHashWithSeed(&key, cs, (byte)nctx, sig, &sl, hbuf, (word32)hl, ht, rnd); }
        else { fn = "wc_MlDsaKey_SignCtxWithSeed"; ret = wc_MlDsaKey_SignCtxWithSeed(&key, cs, (byte)nctx, sig, &sl, msg, (word32)n2, rnd); }
        if (ret != 0) {
            werr(detail, sizeof detail, fn, ret);
            if (prehash && ret == BAD_FUNC_ARG) {   /* hash without an ML-DSA OID mapping */
                snprintf(detail, sizeof detail, "HashML-DSA with %s not supported by %s (BAD_FUNC_ARG)", halg, fn);
                out_status(id, "unsupported", detail);
            } else out_status(id, "error", detail);
        } else {
            char *h = tohex(sig, sl); printf("{\"id\":\"%s\",\"status\":\"ok\",\"signature\":\"%s\"}\n", id, h); free(h);
        }
    } else {
        jstr(line, "signature", f3, sizeof f3); unsigned char *sig = unhex(f3, &n3);
        int res = 0; const char *fn;
        if (internal && hasmu) { fn = "wc_MlDsaKey_VerifyMu"; ret = wc_MlDsaKey_VerifyMu(&key, sig, (word32)n3, msg, (word32)n2, &res); }
        else if (internal) {
#ifdef WOLFSSL_MLDSA_NO_CTX
            fn = "wc_MlDsaKey_Verify"; ret = wc_MlDsaKey_Verify(&key, sig, (word32)n3, msg, (word32)n2, &res);
#else
            free(sig); out_status(id, "unsupported", "Verify_internal on M' needs wc_MlDsaKey_Verify (build with --enable-mldsa=...,no-ctx)"); goto done;
#endif
        } else if (prehash) { fn = "wc_MlDsaKey_VerifyCtxHash"; ret = wc_MlDsaKey_VerifyCtxHash(&key, sig, (word32)n3, cs, (byte)nctx, hbuf, (word32)hl, ht, &res); }
        else { fn = "wc_MlDsaKey_VerifyCtx"; ret = wc_MlDsaKey_VerifyCtx(&key, sig, (word32)n3, cs, (byte)nctx, msg, (word32)n2, &res); }
        if (prehash && ret == BAD_FUNC_ARG && (ht == WC_HASH_TYPE_SHA224 || ht == WC_HASH_TYPE_SHA3_224)) {
            snprintf(detail, sizeof detail, "HashML-DSA with %s not supported by %s (BAD_FUNC_ARG)", halg, fn);
            out_status(id, "unsupported", detail);
        } else {
            /* any error return (bad length, malformed hint, ...) is a rejection */
            printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, (ret == 0 && res == 1) ? "true" : "false");
        }
        free(sig);
    }
done:
    free(kb); free(msg); free(cs); wc_MlDsaKey_Free(&key);
}

static void do_lms(const char *id, const char *param) {
    /* wolfCrypt's LMS API is HSS-only: public key = u32str(L) || lms_pub, signature = u32str(Nspk) || ...
       ACVP gives single-tree LMS keys/signatures, so wrap them as HSS with L=1, Nspk=0. */
    char detail[512]; size_t n1, n2, n3; int ret;
    int parm = lms_parm(param);
    if (parm < 0) { snprintf(detail, sizeof detail, "LMS parameter set %s not in wolfCrypt's wc_LmsParm table for this build", param);
        out_status(id, "unsupported", detail); return; }
    jstr(line, "pk", f1, sizeof f1); jstr(line, "message", f2, sizeof f2); jstr(line, "signature", f3, sizeof f3);
    char *hp = malloc(strlen(f1) + 9), *hs = malloc(strlen(f3) + 9);
    sprintf(hp, "00000001%s", f1); sprintf(hs, "00000000%s", f3);
    unsigned char *pub = unhex(hp, &n1), *msg = unhex(f2, &n2), *sig = unhex(hs, &n3);
    LmsKey key;
    if ((ret = wc_LmsKey_Init(&key, NULL, INVALID_DEVID)) != 0 || (ret = wc_LmsKey_SetLmsParm(&key, (enum wc_LmsParm)parm)) != 0) {
        werr(detail, sizeof detail, "wc_LmsKey_Init/SetLmsParm", ret); out_status(id, "unsupported", detail);
    } else {
        ret = wc_LmsKey_ImportPubRaw(&key, pub, (word32)n1);
        if (ret == 0) ret = wc_LmsKey_Verify(&key, sig, (word32)n3, msg, (int)n2);
        printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, ret == 0 ? "true" : "false");
    }
    wc_LmsKey_Free(&key);
    free(hp); free(hs); free(pub); free(msg); free(sig);
}

int main(void) {
    printf("{\"id\":\"__meta__\",\"library\":\"wolfssl\",\"version\":\"%s (%s)\"}\n",
           LIBWOLFSSL_VERSION_STRING, WOLFSSL_CFG_SUMMARY);
    fflush(stdout);
    wolfCrypt_Init();
    char id[128], op[64], param[96];
    while (fgets(line, sizeof line, stdin)) {
        if (!jstr(line, "id", id, sizeof id) || !jstr(line, "op", op, sizeof op)) continue;
        param[0] = 0; jstr(line, "param", param, sizeof param);
        if (!strncmp(op, "mlkem.", 6) && (!strcmp(op, "mlkem.keygen") || !strcmp(op, "mlkem.encap") ||
            !strcmp(op, "mlkem.decap") || !strcmp(op, "mlkem.ekcheck") || !strcmp(op, "mlkem.dkcheck")))
            do_mlkem(id, op, param);
        else if (!strcmp(op, "mldsa.keygen") || !strcmp(op, "mldsa.sign") || !strcmp(op, "mldsa.verify"))
            do_mldsa(id, op, param);
        else if (!strcmp(op, "lms.verify"))
            do_lms(id, param);
        else
            out_status(id, "unsupported", "unknown op");
        fflush(stdout);
    }
    wolfCrypt_Cleanup();
    return 0;
}
