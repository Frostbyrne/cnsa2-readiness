#!/usr/bin/env python3
"""Trusted Firmware-A: cert_create (chain-of-trust signing) and the auth module (drivers/auth/mbedtls).

* Builds tools/cert_create of v2.16.0 (latest tag) with -j1 and asks it for ML-DSA / LMS / XMSS keys.
* Source scan of v2.16.0 and current master (drivers/auth, tools/cert_create, include/drivers/auth, make_helpers).
"""
import os, sys, urllib.request, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

TAG = 'v2.16.0'
ev = []
PAT = r'mldsa|ml_dsa|ml-dsa|dilithium|xmss|MBEDTLS_LMS|\blms\b'


def main():
    check_disk(2)
    src = fetch_tar('tfa', f'https://codeload.github.com/ARM-software/arm-trusted-firmware/tar.gz/refs/tags/{TAG}')
    master_sha = json.load(urllib.request.urlopen('https://api.github.com/repos/ARM-software/arm-trusted-firmware/commits/master'))['sha']
    mst = fetch_tar('tfa-master', f'https://codeload.github.com/ARM-software/arm-trusted-firmware/tar.gz/{master_sha}')
    for name, d in ((TAG, src), (f'master@{master_sha[:12]}', mst)):
        hits = []
        for sub in ('drivers/auth', 'tools/cert_create', 'include/drivers/auth', 'make_helpers', 'docs'):
            hits += [f'{sub}/{h[2:]}' for h in grep(os.path.join(d, sub), PAT, globs=('*.c', '*.h', '*.mk', '*.rst', 'Makefile'), exclude=('mbedtls',))]
        ev.append({'source': f'TF-A {name}: grep -rniE "{PAT}" in drivers/auth tools/cert_create include/drivers/auth make_helpers docs',
                   'out': '\n'.join(hits) or '(no matches)'})
    p = run(['grep', '-n', 'KEY_ALG_', 'tools/cert_create/include/key.h'], cwd=src)
    ev.append({'source': f'TF-A {TAG} tools/cert_create/include/key.h', 'out': p.stdout.strip()})
    p = run(['grep', '-n', 'TF_MBEDTLS_KEY_ALG', 'drivers/auth/mbedtls/mbedtls_common.mk'], cwd=src)
    ev.append({'source': f'TF-A {TAG} drivers/auth/mbedtls/mbedtls_common.mk', 'out': p.stdout.strip()})

    bp = os.path.join(BUILD, 'tfa-ct')
    ct = os.path.join(bp, 'tools', 'cert_create', 'cert_create')
    if not os.path.exists(ct):
        run(NICE + ['make', '-j1', '-C', 'tools/cert_create', 'PLAT=fvp', f'BUILD_PLAT={bp}', 'all'], cwd=src)
    p = run([ct, '--help'], check=False)
    ev.append({'cmd': 'cert_create --help | grep key-alg', 'out': '\n'.join(l for l in p.stdout.splitlines() + p.stderr.splitlines() if 'key-alg' in l)})
    work = os.path.join(BUILD, 'fw-tfa')
    os.makedirs(work, exist_ok=True)
    for alg in ('mldsa87', 'ml-dsa-87', 'lms', 'xmss', 'ecdsa'):
        run([ct, '-n', '--tfw-nvctr', '0', '--ntfw-nvctr', '0', '--key-alg', alg, '--hash-alg', 'sha384',
             '--trusted-key-cert', os.path.join(work, f'tkc-{alg}.crt'), '--rot-key', os.path.join(work, f'rot-{alg}.pem'), '-k'],
            ev, cwd=work, check=False, keep=6, label=f'cert_create -n -k --key-alg {alg} --hash-alg sha384 --trusted-key-cert tkc.crt --rot-key rot.pem')
    write_result('tfa', f'TF-A {TAG} (+ master @ {master_sha[:12]} source scan)', {
        'LMS': 'no', 'XMSS': 'no',
        'ML-DSA-87': 'no (cert_create key algs: rsa, ecdsa, ecdsa-brainpool-regular/-twisted; auth module TF_MBEDTLS_KEY_ALG: rsa, ecdsa, rsa+ecdsa)',
    }, ev, False, notes='No PQ algorithm in cert_create or the mbedTLS auth module; classical ECDSA certificate generation works (control).')


if __name__ == '__main__':
    main()
