/* LMS signer using Mbed TLS's EXPERIMENTAL MBEDTLS_LMS_PRIVATE code (LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8).
 * Prints {"pk":..,"signature":..} (plain RFC 8554 LMS). usage: mbedtls_lms_sign <message-file> */
#include <psa/crypto.h>
#include <mbedtls/lms.h>
#include <tf-psa-crypto/build_info.h>
#include <stdio.h>
static void hex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
int main(int argc, char **argv) {
    if (argc != 2 || psa_crypto_init() != PSA_SUCCESS) return 2;
    FILE *f = fopen(argv[1], "rb"); if (!f) return 2;
    static unsigned char msg[1 << 20]; size_t mlen = fread(msg, 1, sizeof msg, f); fclose(f);
    unsigned char seed[32]; psa_generate_random(seed, sizeof seed);
    mbedtls_lms_private_t priv; mbedtls_lms_public_t pub; mbedtls_lms_private_init(&priv); mbedtls_lms_public_init(&pub);
    static unsigned char pk[MBEDTLS_LMS_PUBLIC_KEY_LEN(MBEDTLS_LMS_SHA256_M32_H10)];
    static unsigned char sig[MBEDTLS_LMS_SIG_LEN(MBEDTLS_LMS_SHA256_M32_H10, MBEDTLS_LMOTS_SHA256_N32_W8)];
    size_t pkl = 0, sl = 0; int ret;
    if ((ret = mbedtls_lms_generate_private_key(&priv, MBEDTLS_LMS_SHA256_M32_H10, MBEDTLS_LMOTS_SHA256_N32_W8, seed, sizeof seed)) ||
        (ret = mbedtls_lms_calculate_public_key(&pub, &priv)) || (ret = mbedtls_lms_export_public_key(&pub, pk, sizeof pk, &pkl)) ||
        (ret = mbedtls_lms_sign(&priv, msg, (unsigned)mlen, sig, sizeof sig, &sl))) { fprintf(stderr, "mbedtls LMS error -0x%x\n", -ret); return 1; }
    printf("{\"signer\":\"TF-PSA-Crypto %s (MBEDTLS_LMS_PRIVATE)\",\"parm\":\"LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8\",\"pk\":\"", TF_PSA_CRYPTO_VERSION_STRING);
    hex(pk, pkl); printf("\",\"signature\":\""); hex(sig, sl); printf("\"}\n");
    return 0;
}
