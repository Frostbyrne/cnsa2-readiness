/* Mbed TLS / TF-PSA-Crypto driver for the cnsa2-readiness harness. See PROTOCOL.md.
 * Reads JSON Lines on stdin, writes one JSON line per case. Never compares against expected values.
 *
 * LMS: public mbedtls/lms.h API (MBEDTLS_LMS_C). Mbed TLS implements only
 *      LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W8; anything else is reported "unsupported".
 * ML-DSA: TF-PSA-Crypto >= 1.3 has an EXPERIMENTAL pure-ML-DSA-87 driver (mldsa-native, option
 *      TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED) reachable only through private driver-level functions
 *      (tf_psa_crypto_mldsa_*), not through psa_sign_message(). It takes seed-form private keys,
 *      deterministic signing only, and has no context-string parameter (empty context only).
 * Build: probes/firmware/mbedtls.sh */
#include <psa/crypto.h>
#include <mbedtls/lms.h>
#include <tf-psa-crypto/build_info.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)
#include <tf-psa-crypto/private/mldsa.h>
/* declared in drivers/pqcp/src/psa_crypto_mldsa.h (not installed) */
psa_status_t tf_psa_crypto_mldsa_expand_private_key(size_t bits, const uint8_t *standard_key,
    size_t standard_key_length, uint8_t *custom_key, size_t custom_key_size, size_t *custom_key_length);
psa_status_t tf_psa_crypto_mldsa_export_public_key(const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size, uint8_t *data, size_t data_size, size_t *data_length);
psa_status_t tf_psa_crypto_mldsa_sign_message(const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *message,
    size_t message_length, uint8_t *signature, size_t signature_size, size_t *signature_length);
psa_status_t tf_psa_crypto_mldsa_verify_message(const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *message,
    size_t message_length, const uint8_t *signature, size_t signature_length);
#endif

#define MAXLINE (1 << 24)
static char line[MAXLINE], f1[MAXLINE / 2], f2[MAXLINE / 4], f3[MAXLINE / 4];

/* ---- minimal flat-JSON field extraction (inputs contain only strings, bools, no escapes) ---- */
static int jstr(const char *ln, const char *key, char *out, size_t cap) {
    char pat[64]; snprintf(pat, sizeof pat, "\"%s\": \"", key);
    const char *p = strstr(ln, pat);
    if (!p) { snprintf(pat, sizeof pat, "\"%s\":\"", key); p = strstr(ln, pat); if (!p) return 0; }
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
static void puthex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
static void out_status(const char *id, const char *st, const char *detail) {
    printf("{\"id\":\"%s\",\"status\":\"%s\",\"detail\":\"%s\"}\n", id, st, detail);
}

static void do_lms(const char *id, const char *param) {
    if (strcmp(param, "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8") != 0) {
        char d[256];
        snprintf(d, sizeof d, "%s: Mbed TLS LMS implements only LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8", param);
        out_status(id, "unsupported", d); return;
    }
    size_t n1, n2, n3;
    jstr(line, "pk", f1, sizeof f1); jstr(line, "message", f2, sizeof f2); jstr(line, "signature", f3, sizeof f3);
    unsigned char *pub = unhex(f1, &n1), *msg = unhex(f2, &n2), *sig = unhex(f3, &n3);
    mbedtls_lms_public_t ctx; mbedtls_lms_public_init(&ctx);
    int ret = mbedtls_lms_import_public_key(&ctx, pub, n1);
    int ok = 0;
    if (ret == 0) ok = mbedtls_lms_verify(&ctx, msg, n2, sig, n3) == 0;
    /* a public key the library refuses to import is a rejection of the (pk, sig) pair */
    printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, ok ? "true" : "false");
    mbedtls_lms_public_free(&ctx);
    free(pub); free(msg); free(sig);
}

static void do_mldsa(const char *id, const char *op, const char *param) {
#if !defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)
    (void)op; (void)param; out_status(id, "unsupported", "built without TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED");
#else
    char iface[32] = "external", pre[32] = "pure", ctxh[1024] = "";
    if (strcmp(param, "ML-DSA-87") != 0) { out_status(id, "unsupported", "only ML-DSA-87 is implemented"); return; }
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_bits(&a, 87);
    if (!strcmp(op, "mldsa.keygen")) {
        size_t ns; jstr(line, "seed", f1, sizeof f1);
        unsigned char *seed = unhex(f1, &ns);
        static unsigned char joined[32 + 4896], pk[2592]; size_t jl = 0, pl = 0;
        psa_set_key_type(&a, PSA_KEY_TYPE_ML_DSA_KEY_PAIR);
        psa_status_t s = tf_psa_crypto_mldsa_expand_private_key(87, seed, ns, joined, sizeof joined, &jl);
        if (s == PSA_SUCCESS) s = tf_psa_crypto_mldsa_export_public_key(&a, seed, ns, pk, sizeof pk, &pl);
        if (s != PSA_SUCCESS) { char d[64]; snprintf(d, sizeof d, "psa status %d", (int)s); out_status(id, "error", d); }
        else { printf("{\"id\":\"%s\",\"status\":\"ok\",\"pk\":\"", id); puthex(pk, pl);
               printf("\",\"sk\":\""); puthex(joined + 32, jl - 32); printf("\"}\n"); }
        free(seed); return;
    }
    jstr(line, "interface", iface, sizeof iface); jstr(line, "prehash", pre, sizeof pre); jstr(line, "context", ctxh, sizeof ctxh);
    if (strcmp(iface, "external") || strcmp(pre, "pure") || ctxh[0] || strstr(line, "\"mu\"")) {
        out_status(id, "unsupported", "experimental driver: pure ML-DSA with empty context only"); return;
    }
    if (!strcmp(op, "mldsa.sign")) {
        out_status(id, "unsupported", "driver signs only with seed-form private keys; ACVP sigGen supplies expanded sk");
        return;
    }
    size_t n1, n2, n3;
    jstr(line, "pk", f1, sizeof f1); jstr(line, "message", f2, sizeof f2); jstr(line, "signature", f3, sizeof f3);
    unsigned char *pk = unhex(f1, &n1), *msg = unhex(f2, &n2), *sig = unhex(f3, &n3);
    psa_set_key_type(&a, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
    psa_status_t s = tf_psa_crypto_mldsa_verify_message(&a, pk, n1, PSA_ALG_ML_DSA, msg, n2, sig, n3);
    if (s == PSA_SUCCESS || s == PSA_ERROR_INVALID_SIGNATURE || s == PSA_ERROR_INVALID_ARGUMENT)
        printf("{\"id\":\"%s\",\"status\":\"ok\",\"accepted\":%s}\n", id, s == PSA_SUCCESS ? "true" : "false");
    else { char d[64]; snprintf(d, sizeof d, "psa status %d", (int)s); out_status(id, "error", d); }
    free(pk); free(msg); free(sig);
#endif
}

int main(void) {
    printf("{\"id\":\"__meta__\",\"library\":\"tf-psa-crypto\",\"version\":\"%s (LMS_C%s%s)\"}\n",
           TF_PSA_CRYPTO_VERSION_STRING,
#if defined(MBEDTLS_LMS_PRIVATE)
           " +LMS_PRIVATE",
#else
           "",
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)
           " +PQCP_MLDSA_87(experimental)"
#else
           ""
#endif
    );
    fflush(stdout);
    if (psa_crypto_init() != PSA_SUCCESS) { fprintf(stderr, "psa_crypto_init failed\n"); return 1; }
    char id[128], op[64], param[96];
    while (fgets(line, sizeof line, stdin)) {
        if (!jstr(line, "id", id, sizeof id) || !jstr(line, "op", op, sizeof op)) continue;
        param[0] = 0; jstr(line, "param", param, sizeof param);
        if (!strcmp(op, "lms.verify")) do_lms(id, param);
        else if (!strcmp(op, "mldsa.keygen") || !strcmp(op, "mldsa.sign") || !strcmp(op, "mldsa.verify"))
            do_mldsa(id, op, param);
        else out_status(id, "unsupported", "op not implemented by this library");
        fflush(stdout);
    }
    return 0;
}
