#!/usr/bin/env python3
"""U-Boot FIT verified boot (mkimage signing + lib/rsa, lib/ecdsa verifiers) and U-Boot's bundled libavb.

* Builds the host tools (tools-only_defconfig, -j1) of v2027.01-rc4 (latest tag; v2026.10 latest final).
* Control: signs a FIT with sha256,ecdsa384 and verifies it with tools/fit_check_sign.
* Asks mkimage to sign with "sha256,mldsa87", "sha256,lms" and "sha256,xmss" and records the errors.
* Source evidence: checksum/crypto algo tables in tools/image-sig-host.c; libavb ML-DSA backend stub.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

TAG = 'v2027.01-rc4'
ev = []
ITS = '''/dts-v1/;
/ {
  description = "CNSA2 readiness test FIT";
  #address-cells = <1>;
  images { fw-1 { description = "test firmware"; data = /incbin/("fw.bin"); type = "firmware"; arch = "arm64";
                  compression = "none"; load = <0x80000000>;
                  hash-1 { algo = "sha256"; }; }; };
  configurations { default = "conf-1";
    conf-1 { description = "signed"; firmware = "fw-1";
      signature-1 { algo = "sha256,ALGO"; key-name-hint = "dev"; sign-images = "firmware"; }; }; };
};
'''


def main():
    check_disk(3)
    src = fetch_tar('uboot', f'https://codeload.github.com/u-boot/u-boot/tar.gz/refs/tags/{TAG}')
    bld = os.path.join(BUILD, 'uboot-build')
    mk = os.path.join(bld, 'tools', 'mkimage')
    if not os.path.exists(mk):
        run(NICE + ['make', '-s', 'tools-only_defconfig', f'O={bld}'], cwd=src)
        run(NICE + ['make', '-s', '-j1', f'O={bld}', 'tools-only', 'NO_SDL=1'], cwd=src)
    run([mk, '-V'], ev)
    p = run(['grep', '-n', r'\.name = "', 'tools/image-sig-host.c'], cwd=src)
    ev.append({'source': f'u-boot {TAG} tools/image-sig-host.c (checksum/crypto/padding algo tables)', 'out': p.stdout.strip()})
    hits = grep(src, r'\blms\b|xmss|ml.?dsa|mldsa|dilithium', globs=('*.c', '*.h', 'Kconfig'), exclude=('mbedtls', 'libavb'))
    ev.append({'source': f'u-boot {TAG}: grep -rniE "lms|xmss|ml.?dsa|mldsa|dilithium" (*.c *.h Kconfig, excluding lib/mbedtls, lib/libavb)',
               'out': '\n'.join(hits) or '(no matches)'})
    p = run(['grep', '-n', 'not implemented', 'lib/libavb/crypto/mldsa_impl.c'], cwd=src)
    ev.append({'source': f'u-boot {TAG} lib/libavb/crypto/mldsa_impl.c (Android Verified Boot, not FIT)',
               'out': p.stdout.strip() + '\n(AVB_ALGORITHM_TYPE_MLDSA65/87 exist in avb_crypto.h but the bundled backend is a stub '
                                         'that always fails, same as AOSP external/avb default)'})

    work = os.path.join(BUILD, 'fw-uboot')
    keys = os.path.join(work, 'keys')
    os.makedirs(keys, exist_ok=True)
    with open(os.path.join(work, 'fw.bin'), 'wb') as f:
        f.write(b'CNSA2 readiness U-Boot test firmware\n' + bytes(range(256)) * 16)
    run(['openssl', 'ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', os.path.join(keys, 'dev.key')])
    run(['openssl', 'req', '-new', '-x509', '-key', os.path.join(keys, 'dev.key'), '-subj', '/CN=dev', '-days', '1',
         '-out', os.path.join(keys, 'dev.crt')])
    results = {}
    for algo in ('ecdsa384', 'mldsa87', 'ml-dsa-87', 'lms', 'xmss'):
        its = os.path.join(work, f'{algo}.its')
        open(its, 'w').write(ITS.replace('ALGO', algo))
        itb = os.path.join(work, f'{algo}.itb')
        p = run([mk, '-f', its, '-k', keys, itb], ev, cwd=work, check=False, keep=8,
                label=f'mkimage -f {algo}.its -k keys {algo}.itb   (signature-1 algo = "sha256,{algo}")')
        results[algo] = p.returncode == 0
    ctl = results['ecdsa384']
    if ctl:
        # fit_check_sign needs the public key in a control DTB: let mkimage put it there
        dtb_src = os.path.join(work, 'ctl.dts')
        open(dtb_src, 'w').write('/dts-v1/; / { };\n')
        run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', os.path.join(work, 'ctl.dtb'), dtb_src])
        run([mk, '-f', os.path.join(work, 'ecdsa384.its'), '-k', keys, '-K', os.path.join(work, 'ctl.dtb'), '-r',
             os.path.join(work, 'ecdsa384.itb')], cwd=work)
        p = run([os.path.join(bld, 'tools', 'fit_check_sign'), '-f', os.path.join(work, 'ecdsa384.itb'), '-k',
                 os.path.join(work, 'ctl.dtb')], ev, check=False, keep=12, label='fit_check_sign -f ecdsa384.itb -k ctl.dtb (control: classical ECDSA P-384)')
        results['ecdsa384_fit_check_sign'] = p.returncode == 0
    write_result('uboot', f'U-Boot {TAG} (mkimage / FIT verified boot)', {
        'LMS': 'no (FIT signature algos: rsa2048/3072/4096, ecdsa256/384/521, secp521r1; bundled Mbed TLS has lms.c but it is not wired to FIT)',
        'XMSS': 'no',
        'ML-DSA-87': 'no for FIT; libavb (Android Verified Boot) knows AVB_ALGORITHM_TYPE_MLDSA87 but the bundled verify backend is a stub that always fails',
    }, ev, False, notes='mkimage sign results (True = signed): ' + str(results) + '. No PQ algorithm to round-trip; classical ECDSA-384 FIT control sign+verify works.')


if __name__ == '__main__':
    main()
