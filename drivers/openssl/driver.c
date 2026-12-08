/* OpenSSL (>= 3.5) driver for the cnsa2-readiness harness. See PROTOCOL.md.
 * Reads JSON Lines on stdin, writes one JSON line per case. Never compares against expected values. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>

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
static void err_detail(char *buf, size_t cap, const char *what) {
    unsigned long e = ERR_get_error();
    char eb[256] = ""; if (e) ERR_error_string_n(e, eb, sizeof eb);
    for (char *c = eb; *c; c++) if (*c == '"' || *c == '\\') *c = '\'';
    snprintf(buf, cap, "%s: %s", what, eb); ERR_clear_error();
}

/* import a key from raw octets ("pub" or "priv") */
static EVP_PKEY *import_key(const char *alg, const char *field, const unsigned char *b, size_t n) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    EVP_PKEY *pk = NULL;
    if (!c) return NULL;
    OSSL_PARAM p[2] = { OSSL_PARAM_construct_octet_string(field, (void *)b, n), OSSL_PARAM_construct_end() };
    int sel = strcmp(field, "pub") ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    if (EVP_PKEY_fromdata_init(c) <= 0 || EVP_PKEY_fromdata(c, &pk, sel, p) <= 0) pk = NULL;
    EVP_PKEY_CTX_free(c); return pk;
}
static char *get_oct(EVP_PKEY *pk, const char *name) {
    size_t n = 0; if (!EVP_PKEY_get_octet_string_param(pk, name, NULL, 0, &n)) return NULL;
    unsigned char *b = malloc(n);
    if (!EVP_PKEY_get_octet_string_param(pk, name, b, n, &n)) { free(b); return NULL; }
    char *h = tohex(b, n); free(b); return h;
}
static EVP_PKEY *keygen_seed(const char *alg, const unsigned char *seed, size_t n) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL); EVP_PKEY *pk = NULL;
    if (!c) return NULL;
    OSSL_PARAM p[2] = { OSSL_PARAM_construct_octet_string("seed", (void *)seed, n), OSSL_PARAM_construct_end() };
    if (EVP_PKEY_keygen_init(c) <= 0 || !EVP_PKEY_CTX_set_params(c, p) || EVP_PKEY_generate(c, &pk) <= 0) pk = NULL;
    EVP_PKEY_CTX_free(c); return pk;
}

static char line[MAXLINE];
static char f1[MAXLINE / 2], f2[MAXLINE / 2], f3[MAXLINE / 2];

int main(void) {
    printf("{\"id\":\"__meta__\",\"library\":\"openssl\",\"version\":\"%s\"}\n", OpenSSL_version(OPENSSL_VERSION));
    fflush(stdout);
    char id[128], op[64], param[64], detail[512];
    while (fgets(line, sizeof line, stdin)) {
        if (!jstr(line, "id", id, sizeof id) || !jstr(line, "op", op, sizeof op)) continue;
        jstr(line, "param", param, sizeof param);
        size_t n1, n2, n3;
        if (!strcmp(op, "mlkem.keygen")) {
            char d[80], z[80], seedh[160]; jstr(line, "d", d, sizeof d); jstr(line, "z", z, sizeof z);
            snprintf(seedh, sizeof seedh, "%s%s", d, z);
            unsigned char *seed = unhex(seedh, &n1);
            EVP_PKEY *pk = keygen_seed(param, seed, n1);
            if (!pk) { err_detail(detail, sizeof detail, "keygen"); out_status(id, "error", detail); }
            else {
                char *ek = get_oct(pk, "pub"), *dk = get_oct(pk, "priv");
                if (ek && dk) printf("{\"id\":\"%s\",\"status\":\"ok\",\"ek\":\"%s\",\"dk\":\"%s\"}\n", id, ek, dk);
                else out_status(id, "error", "could not export pub/priv");
                free(ek); free(dk); EVP_PKEY_free(pk);
            }
            free(seed);
        } else if (!strcmp(op, "mlkem.encap")) {
            jstr(line, "ek", f1, sizeof f1); jstr(line, "m", f2, sizeof f2);
            unsigned char *ek = unhex(f1, &n1), *m = unhex(f2, &n2);
            EVP_PKEY *pk = import_key(param, "pub", ek, n1);
            if (!pk) { err_detail(detail, sizeof detail, "import ek"); out_status(id, "error", detail); }
            else {
                EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
                OSSL_PARAM p[2] = { OSSL_PARAM_construct_octet_string("ikme", m, n2), OSSL_PARAM_construct_end() };
                size_t clen = 0, klen = 0;
                if (EVP_PKEY_encapsulate_init(c, p) <= 0 || EVP_PKEY_encapsulate(c, NULL, &clen, NULL, &klen) <= 0) {
                    err_detail(detail, sizeof detail, "encapsulate"); out_status(id, "error", detail);
                } else {
                    unsigned char *ct = malloc(clen), *k = malloc(klen);
                    if (EVP_PKEY_encapsulate(c, ct, &clen, k, &klen) <= 0) { err_detail(detail, sizeof detail, "encapsulate"); out_status(id, "error", detail); }
                    else { char *hc = tohex(ct, clen), *hk = tohex(k, klen);
                        printf("{\"id\":\"%s\",\"status\":\"ok\",\"c\":\"%s\",\"k\":\"%s\"}\n", id, hc, hk); free(hc); free(hk); }
                    free(ct); free(k);
                }
                EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
            }
            free(ek); free(m);
        } else if (!strcmp(op, "mlkem.decap")) {
            jstr(line, "dk", f1, sizeof f1); jstr(line, "c", f2, sizeof f2);
            unsigned char *dk = unhex(f1, &n1), *ct = unhex(f2, &n2);
            EVP_PKEY *pk = import_key(param, "priv", dk, n1);
            if (!pk) { err_detail(detail, sizeof detail, "import dk"); out_status(id, "error", detail); }
            else {
                EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL); size_t klen = 0;
                if (EVP_PKEY_decapsulate_init(c, NULL) <= 0 || EVP_PKEY_decapsulate(c, NULL, &klen, ct, n2) <= 0) {
                    err_detail(detail, sizeof detail, "decapsulate"); out_status(id, "error", detail);
                } else {
                    unsigned char *k = malloc(klen);
                    if (EVP_PKEY_decapsulate(c, k, &klen, ct, n2) <= 0) { err_detail(detail, sizeof detail, "decapsulate"); out_status(id, "error", detail); }
                    else { char *hk = tohex(k, klen); printf("{\"id\":\"%s\",\"status\":\"ok\",\"k\":\"%s\"}\n", id, hk); free(hk); }
                    free(k);
                }
                EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
            }
            free(dk); free(ct);
        } else if (!strcmp(op, "mlkem.ekcheck") || !strcmp(op, "mlkem.dkcheck")) {
            int isek = !strcmp(op, "mlkem.ekcheck");
            jstr(line, isek ? "ek" : "dk", f1, sizeof f1);
            unsigned char *b = unhex(f1, &n1);
            EVP_PKEY *pk = import_key(param, isek ? "pub" : "priv", b, n1);
            int acc = pk != NULL;
            if (pk) {  /* also run the library's explicit check, if implemented */
                EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
                int r = isek ? EVP_PKEY_public_check(c) : EVP_PKEY_private_check(c);
                if (r == 0) acc = 0;  /* r == -2: not supported -> rely on import */
                EVP_PKEY_CTX_free(c); EVP_PKEY_free(pk);
            }
            ERR_clear_error();
            printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, acc ? "true" : "false");
            free(b);
        } else if (!strcmp(op, "mldsa.keygen")) {
            jstr(line, "seed", f1, sizeof f1); unsigned char *seed = unhex(f1, &n1);
            EVP_PKEY *pk = keygen_seed(param, seed, n1);
            if (!pk) { err_detail(detail, sizeof detail, "keygen"); out_status(id, "error", detail); }
            else { char *p = get_oct(pk, "pub"), *s = get_oct(pk, "priv");
                if (p && s) printf("{\"id\":\"%s\",\"status\":\"ok\",\"pk\":\"%s\",\"sk\":\"%s\"}\n", id, p, s);
                else out_status(id, "error", "export failed");
                free(p); free(s); EVP_PKEY_free(pk); }
            free(seed);
        } else if (!strcmp(op, "mldsa.sign") || !strcmp(op, "mldsa.verify")) {
            int sign = !strcmp(op, "mldsa.sign");
            char iface[32] = "", pre[32] = "", ctxh[600] = "";
            jstr(line, "interface", iface, sizeof iface); jstr(line, "prehash", pre, sizeof pre); jstr(line, "context", ctxh, sizeof ctxh);
            int hasmu = jstr(line, "mu", f2, sizeof f2);
            if (!hasmu) jstr(line, "message", f2, sizeof f2);
            if (!strcmp(pre, "preHash")) { out_status(id, "unsupported", "HashML-DSA (pre-hash) not exposed by the EVP signature API"); continue; }
            jstr(line, sign ? "sk" : "pk", f1, sizeof f1);
            unsigned char *key = unhex(f1, &n1), *msg = unhex(f2, &n2);
            size_t nctx = 0; unsigned char *cs = unhex(ctxh, &nctx);
            EVP_PKEY *pk = import_key(param, sign ? "priv" : "pub", key, n1);
            if (!pk) { err_detail(detail, sizeof detail, "import key"); out_status(id, "error", detail); free(key); free(msg); free(cs); continue; }
            EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, param, NULL);
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
            OSSL_PARAM p[6]; int np = 0; int det = 0, enc = 0, mu = 1;
            unsigned char *rnd = NULL; size_t nr = 0;
            if (!strcmp(iface, "internal")) {
                if (hasmu) p[np++] = OSSL_PARAM_construct_int("mu", &mu);
                else p[np++] = OSSL_PARAM_construct_int("message-encoding", &enc);
            } else if (nctx) p[np++] = OSSL_PARAM_construct_octet_string("context-string", cs, nctx);
            if (sign) {
                int dflag = 0; jbool(line, "deterministic", &dflag);
                if (dflag) { det = 1; p[np++] = OSSL_PARAM_construct_int("deterministic", &det); }
                else { jstr(line, "rnd", f3, sizeof f3); rnd = unhex(f3, &nr); p[np++] = OSSL_PARAM_construct_octet_string("test-entropy", rnd, nr); }
            }
            p[np] = OSSL_PARAM_construct_end();
            if (sign) {
                size_t slen = 0;
                if (EVP_PKEY_sign_message_init(c, alg, p) <= 0 || EVP_PKEY_sign(c, NULL, &slen, msg, n2) <= 0) {
                    err_detail(detail, sizeof detail, "sign init"); out_status(id, "error", detail);
                } else {
                    unsigned char *sig = malloc(slen);
                    if (EVP_PKEY_sign(c, sig, &slen, msg, n2) <= 0) { err_detail(detail, sizeof detail, "sign"); out_status(id, "error", detail); }
                    else { char *h = tohex(sig, slen); printf("{\"id\":\"%s\",\"status\":\"ok\",\"signature\":\"%s\"}\n", id, h); free(h); }
                    free(sig);
                }
            } else {
                jstr(line, "signature", f3, sizeof f3); unsigned char *sig = unhex(f3, &n3);
                if (EVP_PKEY_verify_message_init(c, alg, p) <= 0) { err_detail(detail, sizeof detail, "verify init"); out_status(id, "error", detail); }
                else { int r = EVP_PKEY_verify(c, sig, n3, msg, n2); ERR_clear_error();
                    printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, r == 1 ? "true" : "false"); }
                free(sig);
            }
            EVP_PKEY_CTX_free(c); EVP_SIGNATURE_free(alg); EVP_PKEY_free(pk);
            free(key); free(msg); free(cs); free(rnd);
        } else if (!strcmp(op, "lms.verify")) {
            /* OpenSSL 3.6 implements LMS/HSS verification ("LMS"); keys/signatures are HSS-encoded (L || ...).
               ACVP gives single-level LMS public keys/signatures: wrap as HSS with L=1, Nspk=0. */
            jstr(line, "pk", f1, sizeof f1); jstr(line, "message", f2, sizeof f2); jstr(line, "signature", f3, sizeof f3);
            char *hp = malloc(strlen(f1) + 9), *hs = malloc(strlen(f3) + 9);
            sprintf(hp, "00000001%s", f1); sprintf(hs, "00000000%s", f3);
            unsigned char *pub = unhex(hp, &n1), *msg = unhex(f2, &n2), *sig = unhex(hs, &n3);
            EVP_PKEY *pk = import_key("LMS", "pub", pub, n1);
            if (!pk) { err_detail(detail, sizeof detail, "import LMS pub"); out_status(id, "unsupported", detail); }
            else {
                EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "LMS", NULL);
                EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
                if (!alg || EVP_PKEY_verify_message_init(c, alg, NULL) <= 0) { err_detail(detail, sizeof detail, "LMS verify init"); out_status(id, "unsupported", detail); }
                else { int r = EVP_PKEY_verify(c, sig, n3, msg, n2); ERR_clear_error();
                    printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, r == 1 ? "true" : "false"); }
                EVP_PKEY_CTX_free(c); EVP_SIGNATURE_free(alg); EVP_PKEY_free(pk);
            }
            free(hp); free(hs); free(pub); free(msg); free(sig);
        } else {
            out_status(id, "unsupported", "unknown op");
        }
        fflush(stdout);
    }
    return 0;
}
