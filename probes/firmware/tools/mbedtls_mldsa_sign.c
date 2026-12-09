/* Deterministic pure ML-DSA-87 (empty context) with TF-PSA-Crypto's EXPERIMENTAL PQCP driver.
 * usage: mbedtls_mldsa_sign <seed-hex(32B)> <message-file>  -> {"pk":..,"signature":..} */
#include <psa/crypto.h>
#include <tf-psa-crypto/build_info.h>
#include <tf-psa-crypto/private/mldsa.h>
#include <stdio.h>
#include <string.h>
psa_status_t tf_psa_crypto_mldsa_export_public_key(const psa_key_attributes_t *, const uint8_t *, size_t, uint8_t *, size_t, size_t *);
psa_status_t tf_psa_crypto_mldsa_sign_message(const psa_key_attributes_t *, const uint8_t *, size_t, psa_algorithm_t, const uint8_t *, size_t, uint8_t *, size_t, size_t *);
static void hex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
int main(int argc, char **argv) {
    if (argc != 3 || strlen(argv[1]) != 64 || psa_crypto_init() != PSA_SUCCESS) return 2;
    unsigned char seed[32]; for (int i = 0; i < 32; i++) { unsigned v; sscanf(argv[1] + 2 * i, "%2x", &v); seed[i] = (unsigned char)v; }
    FILE *f = fopen(argv[2], "rb"); if (!f) return 2;
    static unsigned char msg[1 << 20]; size_t mlen = fread(msg, 1, sizeof msg, f); fclose(f);
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT; psa_set_key_type(&a, PSA_KEY_TYPE_ML_DSA_KEY_PAIR); psa_set_key_bits(&a, 87);
    static unsigned char pk[2592], sig[4627]; size_t pl, sl; psa_status_t s;
    if ((s = tf_psa_crypto_mldsa_export_public_key(&a, seed, 32, pk, sizeof pk, &pl)) ||
        (s = tf_psa_crypto_mldsa_sign_message(&a, seed, 32, PSA_ALG_DETERMINISTIC_ML_DSA, msg, mlen, sig, sizeof sig, &sl))) {
        fprintf(stderr, "psa error %d\n", (int)s); return 1; }
    printf("{\"signer\":\"TF-PSA-Crypto %s PQCP ML-DSA-87\",\"pk\":\"", TF_PSA_CRYPTO_VERSION_STRING); hex(pk, pl);
    printf("\",\"signature\":\""); hex(sig, sl); printf("\"}\n"); return 0;
}
