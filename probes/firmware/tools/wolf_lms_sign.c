/* Stateful LMS signer using wolfCrypt (single tree, HSS L=1). Prints {"pk":..,"signature":..}
 * with the HSS wrappers removed (pk without u32 L, signature without u32 Nspk), i.e. plain
 * SP 800-208 / RFC 8554 LMS. Private key state is kept in memory only (test key, used once).
 * usage: wolf_lms_sign <wc_LmsParm number> <message-file> */
#include <wolfssl/options.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_lms.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned char priv[2048]; static word32 privLen;
static int wcb(const byte *p, word32 n, void *c) { (void)c; if (n > sizeof priv) return WC_LMS_RC_WRITE_FAIL; memcpy(priv, p, n); privLen = n; return WC_LMS_RC_SAVED_TO_NV_MEMORY; }
static int rcb(byte *p, word32 n, void *c) { (void)c; if (n != privLen) return WC_LMS_RC_READ_FAIL; memcpy(p, priv, n); return WC_LMS_RC_READ_TO_MEMORY; }
static void hex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage\n"); return 2; }
    FILE *f = fopen(argv[2], "rb"); if (!f) return 2;
    static unsigned char msg[1 << 20]; size_t mlen = fread(msg, 1, sizeof msg, f); fclose(f);
    LmsKey key; WC_RNG rng; int ret; word32 pl = 0, sl = 0;
    wc_InitRng(&rng);
    if ((ret = wc_LmsKey_Init(&key, NULL, INVALID_DEVID)) || (ret = wc_LmsKey_SetLmsParm(&key, (enum wc_LmsParm)atoi(argv[1]))) ||
        (ret = wc_LmsKey_SetWriteCb(&key, wcb)) || (ret = wc_LmsKey_SetReadCb(&key, rcb)) ||
        (ret = wc_LmsKey_SetContext(&key, NULL)) || (ret = wc_LmsKey_MakeKey(&key, &rng)) ||
        (ret = wc_LmsKey_GetPubLen(&key, &pl)) || (ret = wc_LmsKey_GetSigLen(&key, &sl))) {
        fprintf(stderr, "wolfCrypt LMS setup error %d\n", ret); return 1; }
    unsigned char *pub = malloc(pl), *sig = malloc(sl); word32 pl2 = pl, sl2 = sl;
    if ((ret = wc_LmsKey_ExportPubRaw(&key, pub, &pl2)) || (ret = wc_LmsKey_Sign(&key, sig, &sl2, msg, (int)mlen))) {
        fprintf(stderr, "wolfCrypt LMS sign error %d\n", ret); return 1; }
    printf("{\"signer\":\"wolfSSL %s\",\"parm\":\"%s\",\"pk\":\"", LIBWOLFSSL_VERSION_STRING, wc_LmsKey_ParmToStr((enum wc_LmsParm)atoi(argv[1])));
    hex(pub + 4, pl2 - 4); printf("\",\"signature\":\""); hex(sig + 4, sl2 - 4); printf("\"}\n");
    wc_LmsKey_Free(&key); wc_FreeRng(&rng); return 0;
}
