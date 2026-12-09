#!/usr/bin/env python3
"""Mbed TLS 4.3.0 / TF-PSA-Crypto 1.3.0 (crypto core of TF-M, TF-A, MCUboot): LMS + ML-DSA-87.

1. Build TF-PSA-Crypto 1.3.0 (= the tf-psa-crypto submodule pinned by mbedtls-4.3.0) with
   MBEDTLS_LMS_C (default), MBEDTLS_LMS_PRIVATE (experimental signer) and the experimental
   TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED / _87_ENABLED (mldsa-native driver).
2. Build drivers/mbedtls/driver and run the official ACVP vectors (harness/run.py --public).
3. Cross-stack round trips on a test "firmware image":
   LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8 signed by wolfSSL and by cisco/hash-sigs, verified by Mbed TLS;
   signed by Mbed TLS (LMS_PRIVATE), verified by wolfSSL and hash-sigs;
   LMS SHA-256/192 (M24) signed by wolfSSL -> Mbed TLS (expected: unsupported parameter set);
   ML-DSA-87 (deterministic, empty context) signed by OpenSSL -> Mbed TLS, and Mbed TLS -> OpenSSL.
4. Tampered-signature checks -> private/ only.

usage: probes/firmware/mbedtls.py   (env: WOLFSSL_PREFIX, default /tmp/wolfssl-inst or built into .build)
"""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

TFPSA = '1.3.0'
HASHSIGS = '77688282cbfc0070f5355efeae8d2ea2f57b9168'
CFG = 'MBEDTLS_LMS_PRIVATE;TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED;TF_PSA_CRYPTO_PQCP_MLDSA_87_ENABLED'
ev = []


def driver_verify(cases):
    """Feed lms.verify / mldsa.verify cases to drivers/mbedtls/driver, return {id: output}."""
    inp = ''.join(json.dumps(c) + '\n' for c in cases)
    p = run([os.path.join(ROOT, 'drivers/mbedtls/driver')], input=inp)
    return {o['id']: o for o in map(json.loads, p.stdout.splitlines()) if o['id'] != '__meta__'}


def main():
    check_disk(3)
    os.makedirs(BIN, exist_ok=True)
    src = fetch_tar('tfpsa', f'https://github.com/Mbed-TLS/TF-PSA-Crypto/releases/download/tf-psa-crypto-{TFPSA}/tf-psa-crypto-{TFPSA}.tar.bz2')
    inst = os.path.join(BUILD, 'tfpsa-inst')
    if not os.path.exists(os.path.join(inst, 'lib', 'libtfpsacrypto.a')):
        bld = os.path.join(BUILD, 'tfpsa-build')
        run(NICE + ['cmake', '-S', src, '-B', bld, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', '-DENABLE_PROGRAMS=OFF',
                    '-DENABLE_TESTING=OFF', '-DTF_PSA_CRYPTO_FATAL_WARNINGS=OFF', f'-DTF_PSA_CRYPTO_CONFIG_SET={CFG}',
                    f'-DCMAKE_INSTALL_PREFIX={inst}'])
        run(NICE + ['ninja', '-C', bld, '-j1', 'install'])
    inc, lib = ['-I', os.path.join(inst, 'include')], ['-L', os.path.join(inst, 'lib'), '-ltfpsacrypto']
    run(['cc', '-O1', '-o', os.path.join(ROOT, 'drivers/mbedtls/driver'), os.path.join(ROOT, 'drivers/mbedtls/driver.c')] + inc + lib, ev,
        label='cc drivers/mbedtls/driver.c (TF-PSA-Crypto 1.3.0, config +' + CFG + ')')
    for t in ('mbedtls_lms_sign', 'mbedtls_mldsa_sign'):
        run(['cc', '-O1', '-o', os.path.join(BIN, t), os.path.join(TOOLS, t + '.c')] + inc + lib)
    # source evidence
    ev.append({'source': 'tf-psa-crypto-1.3.0 include/mbedtls/lms.h:74-82',
               'out': 'MBEDTLS_LMS_SHA256_M32_H10 = 0x6 / MBEDTLS_LMOTS_SHA256_N32_W8 = 4 are the only LMS/LM-OTS types (no SHA-256/192, no SHAKE)'})
    ev.append({'source': 'tf-psa-crypto-1.3.0 include/psa/crypto_config.h (MBEDTLS_LMS_PRIVATE)',
               'out': '"Functions enabled by this option are experimental, and should not be used in production."'})
    ev.append({'source': 'tf-psa-crypto-1.3.0 ChangeLog (1.3.0 Features)',
               'out': 'A limited subset of ML-DSA is available from the driver dispatch layer ... Only pureML-DSA-87 is supported '
                      'for now. This interface is experimental ... ML-DSA is not yet exposed to applications.'})
    ev.append({'source': 'drivers/pqcp/src/psa_crypto_mldsa.c tf_psa_crypto_mldsa_sign_setup',
               'out': 'hedged signing returns PSA_ERROR_NOT_SUPPORTED ("not implemented yet"); deterministic only; no context string'})

    # 2. official ACVP vectors
    run(NICE + ['python3', 'harness/run.py', '--public', '--lib', f'tfpsa-crypto-{TFPSA}', '--cmd', 'drivers/mbedtls/driver',
                '--ops', 'lms.verify,mldsa.keygen,mldsa.sign,mldsa.verify'], ev, cwd=ROOT)

    # 3. round trips
    wolf = os.environ.get('WOLFSSL_PREFIX', '/tmp/wolfssl-inst')
    if not os.path.exists(os.path.join(wolf, 'lib')):
        wolf = os.path.join(BUILD, 'wolfssl-inst')
        if not os.path.exists(os.path.join(wolf, 'lib')):
            run(['bash', 'ci/build_wolfssl.sh', 'v5.9.4-stable', wolf], cwd=ROOT, env=dict(os.environ, JOBS='1'))
    wenv = dict(os.environ, LD_LIBRARY_PATH=os.path.join(wolf, 'lib'))
    run(['cc', '-O1', '-o', os.path.join(BIN, 'wolf_lms_sign'), os.path.join(TOOLS, 'wolf_lms_sign.c'),
         '-I', os.path.join(wolf, 'include'), '-L', os.path.join(wolf, 'lib'), '-lwolfssl', '-lm'])
    hs = fetch_tar('hashsigs', f'https://codeload.github.com/cisco/hash-sigs/tar.gz/{HASHSIGS}')
    if not os.path.exists(os.path.join(hs, 'demo')):
        run(NICE + ['make', '-j1', 'demo'], cwd=hs)
    ossl = os.environ.get('OPENSSL', 'openssl')

    work = tempfile.mkdtemp(prefix='fw-mbedtls-', dir=BUILD)
    img = os.path.join(work, 'firmware.bin')
    with open(img, 'wb') as f:
        f.write(b'CNSA2 readiness test firmware image\n' + bytes(range(256)) * 16)
    msg = open(img, 'rb').read().hex()
    P32 = 'LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8'
    rt = {}
    neg = []

    def lms_case(name, param, pk, sig, verifier_cases):
        verifier_cases.append({'id': name, 'op': 'lms.verify', 'param': param, 'pk': pk, 'message': msg, 'signature': sig})
        neg.append({'id': name + '-tampered', 'op': 'lms.verify', 'param': param, 'pk': pk, 'message': msg, 'signature': flip(sig)})

    cases = []
    w = json.loads(run([os.path.join(BIN, 'wolf_lms_sign'), '7', img], ev, env=wenv,
                       label='wolf_lms_sign 7 (WC_LMS_PARM_L1_H10_W8) firmware.bin', keep=0).stdout)
    lms_case('wolfssl->mbedtls LMS M32_H10_W8', P32, w['pk'], w['signature'], cases)
    w192 = json.loads(run([os.path.join(BIN, 'wolf_lms_sign'), '42', img], ev, env=wenv,
                          label='wolf_lms_sign 42 (WC_LMS_PARM_SHA256_192_L1_H10_W8) firmware.bin', keep=0).stdout)
    cases.append({'id': 'wolfssl->mbedtls LMS SHA256/192 M24_H10_W8', 'op': 'lms.verify',
                  'param': 'LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W8', 'pk': w192['pk'], 'message': msg, 'signature': w192['signature']})
    # cisco/hash-sigs (HSS with L=1: strip u32 L from the .pub and u32 Nspk from the .sig)
    key = os.path.join(work, 'hskey')
    run(['./demo', 'genkey', key, '10/8'], ev, cwd=hs, label='hash-sigs demo genkey hskey 10/8')
    run(['./demo', 'sign', key, img], ev, cwd=hs, label='hash-sigs demo sign hskey firmware.bin')
    hpk = open(key + '.pub', 'rb').read()
    hsig = open(img + '.sig', 'rb').read()
    assert hpk[:4] == b'\0\0\0\1' and hsig[:4] == b'\0\0\0\0', 'expected HSS L=1'
    lms_case('hash-sigs->mbedtls LMS M32_H10_W8', P32, hpk[4:].hex(), hsig[4:].hex(), cases)
    # ML-DSA-87: OpenSSL -> Mbed TLS (same seed: both must derive the same key pair)
    seed = '2a' * 32
    pem = os.path.join(work, 'mldsa87.pem')
    run([ossl, 'genpkey', '-algorithm', 'ML-DSA-87', '-pkeyopt', f'hexseed:{seed}', '-out', pem], ev)
    p = subprocess.run([ossl, 'pkey', '-in', pem, '-pubout', '-outform', 'DER'], capture_output=True)
    opk = p.stdout[-2592:].hex()
    osig_f = os.path.join(work, 'ossl.sig')
    run([ossl, 'pkeyutl', '-sign', '-rawin', '-inkey', pem, '-in', img, '-out', osig_f, '-pkeyopt', 'deterministic:1'], ev)
    osig = open(osig_f, 'rb').read().hex()
    cases.append({'id': 'openssl->mbedtls ML-DSA-87', 'op': 'mldsa.verify', 'param': 'ML-DSA-87', 'interface': 'external',
                  'prehash': 'pure', 'context': '', 'pk': opk, 'message': msg, 'signature': osig})
    neg.append(dict(cases[-1], id='openssl->mbedtls ML-DSA-87-tampered', signature=flip(osig)))

    out = driver_verify(cases)
    ev.append({'cmd': 'drivers/mbedtls/driver <cross-stack lms.verify / mldsa.verify cases>',
               'out': json.dumps({k: {kk: vv for kk, vv in v.items() if kk != 'id'} for k, v in out.items()})})
    for k, v in out.items():
        rt[k] = v.get('accepted') if v['status'] == 'ok' else v['status']

    # Mbed TLS signs -> wolfSSL (existing wolfssl driver) and hash-sigs verify
    m = json.loads(run([os.path.join(BIN, 'mbedtls_lms_sign'), img], ev, label='mbedtls_lms_sign firmware.bin', keep=0).stdout)
    wc = {'id': 'mbedtls->wolfssl LMS M32_H10_W8', 'op': 'lms.verify', 'param': P32, 'pk': m['pk'], 'message': msg, 'signature': m['signature']}
    wdrv = os.path.join(ROOT, 'drivers/wolfssl/driver')
    if os.path.exists(wdrv):
        o = [json.loads(l) for l in run([wdrv], env=wenv, input=json.dumps(wc) + '\n').stdout.splitlines()]
        o = [x for x in o if x['id'] == wc['id']][0]
        rt[wc['id']] = o.get('accepted') if o['status'] == 'ok' else o['status']
        ev.append({'cmd': 'drivers/wolfssl/driver <mbedtls-made LMS signature>', 'out': json.dumps(o)})
    with open(key + '.pub', 'wb') as f:      # hash-sigs verify: wrap as HSS L=1
        f.write(b'\0\0\0\1' + bytes.fromhex(m['pk']))
    with open(img + '.sig', 'wb') as f:
        f.write(b'\0\0\0\0' + bytes.fromhex(m['signature']))
    p = run(['./demo', 'verify', key, img], ev, cwd=hs, check=False, label='hash-sigs demo verify (Mbed TLS-made signature)')
    rt['mbedtls->hash-sigs LMS M32_H10_W8'] = 'Signature verified' in p.stdout
    # ML-DSA-87: Mbed TLS -> OpenSSL
    ms = json.loads(run([os.path.join(BIN, 'mbedtls_mldsa_sign'), seed, img], keep=0).stdout)
    rt['mbedtls ML-DSA-87 pk == openssl pk (same seed)'] = ms['pk'] == opk
    rt['mbedtls ML-DSA-87 deterministic sig == openssl deterministic sig'] = ms['signature'] == osig
    msig_f = os.path.join(work, 'mbed.sig')
    open(msig_f, 'wb').write(bytes.fromhex(ms['signature']))
    p = run([ossl, 'pkeyutl', '-verify', '-rawin', '-inkey', pem, '-in', img, '-sigfile', msig_f], ev, check=False,
            label='openssl pkeyutl -verify -rawin (ML-DSA-87 signature made by TF-PSA-Crypto)')
    rt['mbedtls->openssl ML-DSA-87'] = p.returncode == 0 and 'Successfully' in p.stdout
    ev.append({'roundtrips': rt})

    # 4. negative checks, private only
    nout = driver_verify(neg)
    write_private('firmware-mbedtls-negative.json', {'note': 'tampered signatures (one byte flipped); expect accepted=false',
                                                      'results': nout,
                                                      'any_accepted': any(v.get('accepted') for v in nout.values())})

    lms_ok = all(rt.get(k) is True for k in ('wolfssl->mbedtls LMS M32_H10_W8', 'hash-sigs->mbedtls LMS M32_H10_W8',
                                            'mbedtls->wolfssl LMS M32_H10_W8', 'mbedtls->hash-sigs LMS M32_H10_W8'))
    ml_ok = rt.get('openssl->mbedtls ML-DSA-87') is True and rt.get('mbedtls->openssl ML-DSA-87') is True
    write_result('mbedtls', f'Mbed TLS 4.3.0 / TF-PSA-Crypto {TFPSA}', {
        'LMS': 'verify (MBEDTLS_LMS_C, default on) + experimental sign (MBEDTLS_LMS_PRIVATE); ONLY LMS_SHA256_M32_H10/'
               'LMOTS_SHA256_N32_W8 - no SHA-256/192 (all official ACVP LMS vectors, which are M24, are unsupported)',
        'XMSS': 'no',
        'ML-DSA-87': 'experimental, private driver-level API only (TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED, mldsa-native): '
                     'keygen-from-seed, deterministic pure sign, verify; empty context only; not reachable via psa_sign_message/psa_verify_message',
    }, ev, lms_ok and ml_ok, notes='round trips: ' + json.dumps(rt))


if __name__ == '__main__':
    main()
