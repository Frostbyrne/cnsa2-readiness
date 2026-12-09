/* Ask an in-process libtpms TPM 2.0 which algorithms it implements: TPMLIB_GetInfo (specification,
 * runtime algorithms) and a real TPM2_Startup + TPM2_GetCapability(TPM_CAP_ALGS) round trip.
 * Prints JSON {libtpms_version, info, cap_algs:[{"id":"0x0001","attrs":"0x..."}...]}.
 * NV state goes to $TPM_PATH (set it to a scratch directory). */
#include <libtpms/tpm_library.h>
#include <libtpms/tpm_error.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void jesc(const char *s) { putchar('"'); for (; s && *s; s++) { if (*s == '"' || *s == '\\') putchar('\\'); if (*s != '\n') putchar(*s); } putchar('"'); }
int main(void) {
    unsigned char *resp = NULL; uint32_t rlen = 0, rsz = 0;
    if (TPMLIB_ChooseTPMVersion(TPMLIB_TPM_VERSION_2) || TPMLIB_MainInit()) { fprintf(stderr, "init failed\n"); return 1; }
    unsigned char startup[] = {0x80,0x01, 0,0,0,0x0c, 0,0,0x01,0x44, 0,0};
    TPMLIB_Process(&resp, &rlen, &rsz, startup, sizeof startup);
    unsigned char getcap[] = {0x80,0x01, 0,0,0,0x16, 0,0,0x01,0x7a, 0,0,0,0, 0,0,0,0, 0,0,1,0};
    if (TPMLIB_Process(&resp, &rlen, &rsz, getcap, sizeof getcap) || rlen < 19) { fprintf(stderr, "GetCapability failed\n"); return 1; }
    uint32_t rc = (uint32_t)resp[6] << 24 | resp[7] << 16 | resp[8] << 8 | resp[9];
    uint32_t v = TPMLIB_GetVersion();
    printf("{\"libtpms_version\":\"%u.%u.%u\",\"getcap_rc\":\"0x%x\",\"info\":", v >> 16, (v >> 8) & 0xff, v & 0xff, rc);
    jesc(TPMLIB_GetInfo(TPMLIB_INFO_TPMSPECIFICATION | TPMLIB_INFO_RUNTIME_ALGORITHMS));
    printf(",\"cap_algs\":[");
    uint32_t n = (uint32_t)resp[15] << 24 | resp[16] << 16 | resp[17] << 8 | resp[18];
    for (uint32_t i = 0; i < n && 19 + 6 * i + 6 <= rlen; i++) {
        const unsigned char *p = resp + 19 + 6 * i;
        printf("%s{\"id\":\"0x%04x\",\"attrs\":\"0x%08x\"}", i ? "," : "", p[0] << 8 | p[1], (unsigned)(p[2] << 24 | p[3] << 16 | p[4] << 8 | p[5]));
    }
    printf("]}\n");
    TPMLIB_Terminate();
    return 0;
}
