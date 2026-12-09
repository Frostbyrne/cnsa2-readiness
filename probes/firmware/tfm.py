#!/usr/bin/env python3
"""Trusted Firmware-M: BL1_2 (verifies BL2) and BL2 (= MCUboot) image-signature algorithms.

* Source scan of TF-M v2.3.1 (latest release tag): bl1/config, bl1/bl1_1/shared_lib/pq_crypto, tools/modules/sign_data.py,
  config/config_base.cmake (pinned MCUboot and TF-PSA-Crypto versions).
* Round trip for BL1_2's LMS path: key generated exactly as bl1/bl1_2/CMakeLists.txt does
  (`hsslms genkey --levels 1 --lms 10 --lmots 8 --alg sha256 --trunc 32`), a test BL2 image signed with TF-M's own
  tools/modules/sign_data.py (sign_alg="LMS"), public key extracted with its get_pubkey(), signature verified with
  mbedtls_lms_import_public_key + mbedtls_lms_verify (= bl1/bl1_1/shared_lib/pq_crypto/pq_crypto_psa.c) via
  drivers/mbedtls/driver (TF-PSA-Crypto 1.3.0; TF-M v2.3.1 pins v1.1.1, same lms.c API).
Requires probes/firmware/mbedtls.py to have been run first.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

TAG = 'TF-Mv2.3.1'
ev = []


def main():
    check_disk(2)
    src = fetch_tar('tfm', f'https://codeload.github.com/TrustedFirmware-M/trusted-firmware-m/tar.gz/refs/tags/{TAG}')
    for f, pat in (('config/config_base.cmake', 'MCUBOOT_VERSION|TF_PSA_CRYPTO_VERSION'),
                   ('bl1/config/bl1_config_default.cmake', 'SIGNING_ALG|ENABLE_LMS'),
                   ('bl1/bl1_1/shared_lib/pq_crypto/pq_crypto_psa.c', 'mbedtls_lms'),
                   ('bl1/bl1_2/CMakeLists.txt', 'hsslms|--lms'),
                   ('platform/ext/target/arm/mps4/common/check_config.cmake', 'LMS')):
        p = run(['grep', '-nE', pat, f], cwd=src, check=False)
        ev.append({'source': f'{TAG} {f}', 'out': p.stdout.strip()})
    hits = grep(src, r'ml.?dsa|mldsa|dilithium|xmss', globs=('*.c', '*.h', '*.cmake', '*.py', 'CMakeLists.txt'))
    ev.append({'source': f'{TAG}: grep -rniE "ml.?dsa|mldsa|dilithium|xmss" (*.c *.h *.cmake *.py)', 'out': '\n'.join(hits) or '(no matches)'})
    ev.append({'source': 'BL2', 'out': 'TF-M BL2 is MCUboot (MCUBOOT_VERSION v2.4.0): RSA/ECDSA/Ed25519 only, see results/firmware-mcuboot.json'})

    venv = os.path.join(BUILD, 'venv-fw')
    py, hsslms = os.path.join(venv, 'bin', 'python'), os.path.join(venv, 'bin', 'hsslms')
    if not os.path.exists(py):
        run(['python3', '-m', 'venv', venv])
        run([py, '-m', 'pip', 'install', '-q', 'cryptography', 'intelhex', 'click', 'cbor2', 'pyhsslms', 'pyyaml', 'pyelftools', 'libclang', 'pyasn1'])
    work = os.path.join(BUILD, 'fw-tfm')
    os.makedirs(work, exist_ok=True)
    shim = os.path.join(work, 'pkg')
    os.makedirs(shim, exist_ok=True)
    if not os.path.exists(os.path.join(shim, 'tfm_tools')):
        os.symlink(os.path.join(src, 'tools', 'modules'), os.path.join(shim, 'tfm_tools'))
    for e in ('.prv', '.pub'):
        if os.path.exists(os.path.join(work, 'rotpk' + e)):
            os.remove(os.path.join(work, 'rotpk' + e))
    run([hsslms, 'genkey', 'rotpk', '--levels', '1', '--lms', '10', '--lmots', '8', '--alg', 'sha256', '--trunc', '32'], ev, cwd=work,
        label='hsslms genkey rotpk --levels 1 --lms 10 --lmots 8 --alg sha256 --trunc 32   (as in bl1/bl1_2/CMakeLists.txt)')
    img = os.path.join(work, 'bl2.bin')
    with open(img, 'wb') as f:
        f.write(b'CNSA2 readiness TF-M BL2 test image\n' + bytes(range(256)) * 64)
    code = ('import sys,json;sys.path.insert(0,sys.argv[1]);from tfm_tools.sign_data import sign_data,get_pubkey;'
            'd=open(sys.argv[2],"rb").read();s=sign_data(d,sys.argv[3],"LMS");'
            'print(json.dumps({"pk":get_pubkey(sys.argv[3],"LMS").hex(),"signature":s.hex(),"message":d.hex()}))')
    o = json.loads(run([py, '-c', code, shim, img, os.path.join(work, 'rotpk.prv')], ev, cwd=work, keep=0,
                       label='python: tfm_tools.sign_data.sign_data(bl2.bin, "rotpk.prv", "LMS"); get_pubkey(...)').stdout)
    case = {'id': 'tfm-sign_data->mbedtls_lms_verify', 'op': 'lms.verify', 'param': 'LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8', **o}
    drv = os.path.join(ROOT, 'drivers/mbedtls/driver')
    out = [json.loads(l) for l in run([drv], input=json.dumps(case) + '\n').stdout.splitlines()][-1]
    ev.append({'cmd': 'drivers/mbedtls/driver lms.verify (mbedtls_lms_import_public_key + mbedtls_lms_verify, as BL1_2 pq_crypto_verify)',
               'out': json.dumps({'pk_len': len(o['pk']) // 2, 'sig_len': len(o['signature']) // 2, **out})})
    neg = [json.loads(l) for l in run([drv], input=json.dumps(dict(case, id='tampered', signature=flip(o['signature']))) + '\n').stdout.splitlines()][-1]
    write_private('firmware-tfm-negative.json', {'tampered_bl2_lms_sig': neg})
    rt = out.get('accepted') is True
    write_result('tfm', f'{TAG} (pins MCUboot v2.4.0, TF-PSA-Crypto v1.1.1)', {
        'LMS': 'BL1_2 -> BL2 verification: LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8 via Mbed TLS (TFM_BL1_2_CM/DM_SIGNING_ALG '
               'default "LMS"; BL1 used on RSE/Corstone platforms); BL2 (MCUboot) -> runtime images: no',
        'XMSS': 'no',
        'ML-DSA-87': 'no',
    }, ev, rt, notes='BL1_2 LMS path round-tripped with TF-M tooling + Mbed TLS verifier; no SHA-256/192. '
                     'bl1.rst says LMS signatures are 1912 bytes; the H10/W8 signature produced is ' + str(len(o['signature']) // 2) + ' bytes.')


if __name__ == '__main__':
    main()
