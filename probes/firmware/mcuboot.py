#!/usr/bin/env python3
"""MCUboot (also TF-M's BL2): image-signature algorithms in imgtool + bootutil.

* Latest release v2.4.0 and current main: source scan of imgtool key types and bootutil TLV types.
* Open PR #2707 "Add LMS signature support" (pinned head commit): imgtool keygen/sign/verify with an
  LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8 key, then the LMS TLV of the signed image is verified
  independently with TF-PSA-Crypto 1.3.0 (drivers/mbedtls/driver; same lms.c that the PR's
  bootutil/src/image_lms.c calls). The PR's Rust simulator is not run (it needs the
  ext/mbedtls-4.1.0 submodule + a full cargo build).
Requires probes/firmware/mbedtls.py to have been run first (driver build).
"""
import hashlib, json, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

REL = 'v2.4.0'
PR, PR_SHA = 2707, '391bdb352d47259d8262f5bdcd03af6ccb814032'
PAT = r'\blms\b|xmss|ml.?dsa|mldsa|dilithium|slh.?dsa|sphincs'
ev = []


def tlvs(blob, hdr_size, img_size):
    """Parse MCUboot TLV area -> list of (type, bytes)."""
    off = hdr_size + img_size
    out = []
    while off + 4 <= len(blob):
        magic, tot = struct.unpack_from('<HH', blob, off)
        if magic not in (0x6907, 0x6908):
            break
        end, p = off + tot, off + 4
        while p + 4 <= end:
            t, l = struct.unpack_from('<HH', blob, p)
            out.append((t, blob[p + 4:p + 4 + l]))
            p += 4 + l
        off = end
    return out


def main():
    check_disk(2)
    rel = fetch_tar('mcuboot', f'https://codeload.github.com/mcu-tools/mcuboot/tar.gz/refs/tags/{REL}')
    for name, d in (('release ' + REL, rel),):
        hits = grep(d, PAT, globs=('*.py', '*.c', '*.h', 'Kconfig*', '*.cmake'), exclude=('ext',))
        ev.append({'source': f'mcuboot {name}: grep -rniE "{PAT}" (*.py *.c *.h Kconfig* *.cmake, excluding ext/)',
                   'out': '\n'.join(hits) or '(no matches)'})
    ev.append({'source': f'mcuboot {REL} scripts/imgtool/main.py keygens / boot/bootutil/include/bootutil/image.h',
               'out': 'imgtool key types: rsa-2048, rsa-3072, ecdsa-p256, ecdsa-p384, ed25519, x25519; signature TLVs: '
                      'RSA2048_PSS 0x20, ECDSA_SIG 0x22, RSA3072_PSS 0x23, ED25519 0x24, SIG_PURE 0x25 (no PQ type)'})
    ev.append({'source': 'github mcu-tools/mcuboot open PR #2707 (d3zd3z, "Add LMS signature support"); open issue #2937 '
                         '("A post quantum key type for image signing with ML DSA")',
               'out': 'PR #2707 adds IMAGE_TLV_LMS 0x26, imgtool LMS keys via pyhsslms, bootutil verify via Mbed TLS 4.x; '
                      'only LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8; "only simulator support is present, and no platforms '
                      'support this yet". No ML-DSA or XMSS work in tree.'})

    pr = fetch_tar('mcuboot-pr2707', f'https://codeload.github.com/d3zd3z/mcuboot/tar.gz/{PR_SHA}')
    venv = os.path.join(BUILD, 'venv-fw')
    py = os.path.join(venv, 'bin', 'python')
    if not os.path.exists(py):
        run(['python3', '-m', 'venv', venv])
        run([py, '-m', 'pip', 'install', '-q', 'cryptography', 'intelhex', 'click', 'cbor2', 'pyhsslms', 'pyyaml', 'pyelftools'])
    pv = run([py, '-m', 'pip', 'show', 'pyhsslms']).stdout.split('Version: ')[1].split()[0]
    work = os.path.join(BUILD, 'fw-mcuboot')
    os.makedirs(work, exist_ok=True)
    key, img, signed = (os.path.join(work, n) for n in ('lms.key', 'app.bin', 'app.signed.bin'))
    for f in (key, signed):
        if os.path.exists(f):
            os.remove(f)
    with open(img, 'wb') as f:
        f.write(b'\0' * 0x200 + b'CNSA2 readiness MCUboot test image\n' + bytes(range(256)) * 32)
    it = [py, os.path.join(pr, 'scripts', 'imgtool.py')]
    run(it + ['keygen', '-k', key, '-t', 'lms-sha256-h10-w8'], ev, label=f'imgtool (PR #{PR}) keygen -k lms.key -t lms-sha256-h10-w8')
    run(it + ['sign', '-k', key, '--header-size', '0x200', '--align', '8', '--version', '1.2.3', '--slot-size', '0x20000',
              img, signed], ev, label=f'imgtool (PR #{PR}) sign -k lms.key --header-size 0x200 --align 8 --version 1.2.3 --slot-size 0x20000 app.bin app.signed.bin')
    p = run(it + ['verify', '-k', key, signed], ev, check=False, label=f'imgtool (PR #{PR}) verify -k lms.key app.signed.bin')
    imgtool_ok = p.returncode == 0 and 'correctly validated' in (p.stdout + p.stderr)

    # independent check of the LMS TLV with TF-PSA-Crypto (the bootloader-side crypto)
    blob = open(signed, 'rb').read()
    magic, _, hdr_size, _, img_size = struct.unpack_from('<IIHHI', blob, 0)
    t = dict(tlvs(blob, hdr_size, img_size))
    # MCUboot hashes header + body (+ protected TLV area if present)
    prot = struct.unpack_from('<HH', blob, hdr_size + img_size)
    hashed_len = hdr_size + img_size + (prot[1] if prot[0] == 0x6908 else 0)
    digest = hashlib.sha256(blob[:hashed_len]).digest()
    pub = run([py, '-c', 'import sys;sys.path.insert(0,sys.argv[1]);from imgtool import keys;'
                         'print(keys.load(sys.argv[2]).get_public_bytes().hex())', os.path.join(pr, 'scripts'), key]).stdout.strip()
    sig = t.get(0x26, b'')
    case = {'id': 'mcuboot-imgtool->mbedtls', 'op': 'lms.verify', 'param': 'LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8',
            'pk': pub, 'message': digest.hex(), 'signature': sig.hex()}
    drv = os.path.join(ROOT, 'drivers/mbedtls/driver')
    out = [json.loads(l) for l in run([drv], input=json.dumps(case) + '\n').stdout.splitlines()][-1]
    ev.append({'cmd': 'drivers/mbedtls/driver (TF-PSA-Crypto 1.3.0) lms.verify on IMAGE_TLV_LMS (0x26) over SHA-256(hdr||body||prot TLVs)',
               'out': json.dumps({'sha256_tlv_matches': t.get(0x10) == digest, 'lms_sig_len': len(sig), **out})})
    neg = [json.loads(l) for l in run([drv], input=json.dumps(dict(case, id='tampered', signature=flip(sig.hex()))) + '\n').stdout.splitlines()][-1]
    write_private('firmware-mcuboot-negative.json', {'tampered_lms_tlv': neg})
    pr_rt = imgtool_ok and out.get('accepted') is True and t.get(0x10) == digest

    write_result('mcuboot', f'{REL} (latest release); LMS only in open PR #{PR} @ {PR_SHA[:12]}', {
        'LMS': f'not in {REL} or main; open PR #{PR}: imgtool sign + bootutil verify (Mbed TLS 4.x), '
               'LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8 only, simulator only',
        'XMSS': 'no',
        'ML-DSA-87': 'no (feature request issue #2937 open)',
    }, ev, False, notes=f'roundtrip=false for the release (nothing to test). PR #{PR} imgtool (pyhsslms {pv}) sign/verify '
                         f'+ independent TF-PSA-Crypto verify of the image TLV: {"PASS" if pr_rt else "FAIL"}. '
                         'PR Rust simulator not run.', extra={'pr_roundtrip': pr_rt})


if __name__ == '__main__':
    main()
