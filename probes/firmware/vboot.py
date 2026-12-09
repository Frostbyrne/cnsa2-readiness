#!/usr/bin/env python3
"""coreboot vboot / vboot_reference (ChromeOS verified boot): signature algorithms.

Source-only probe (futility needs a large dependency set): shallow clone of vboot_reference HEAD,
vb2 crypto enums (firmware/2lib/include/2crypto.h), grep for PQ algorithms, and the AVB glue
(firmware/avb/Makefile, which compiles AOSP libavb incl. its ML-DSA stub backend).
Also checks coreboot's vboot integration Kconfig for any non-RSA key options.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

ev = []
PAT = r'\blms\b|xmss|ml.?dsa|mldsa|dilithium|slh.?dsa|sphincs'


def clone(name, url, sparse=None):
    d = os.path.join(SRC, name)
    if not os.path.isdir(d):
        if sparse:
            run(['git', 'clone', '-q', '--depth', '1', '--filter=blob:none', '--sparse', url, d])
            run(['git', 'sparse-checkout', 'set'] + sparse, cwd=d)
        else:
            run(['git', 'clone', '-q', '--depth', '1', url, d])
    return d, run(['git', 'log', '-1', '--format=%H %cs'], cwd=d).stdout.strip()


def main():
    check_disk(1)
    vb, vrev = clone('vboot', 'https://chromium.googlesource.com/chromiumos/platform/vboot_reference')
    p = run(['grep', '-nE', 'VB2_SIG_[A-Z0-9_]+ *=|VB2_ALG_[A-Z0-9_]+ *=', 'firmware/2lib/include/2crypto.h'], cwd=vb)
    ev.append({'source': f'vboot_reference {vrev} firmware/2lib/include/2crypto.h', 'out': p.stdout.strip()})
    hits = grep(vb, PAT, globs=('*.c', '*.h', '*.py', '*.sh', 'Makefile'), exclude=('tests',))
    ev.append({'source': f'vboot_reference {vrev}: grep -rniE "{PAT}" (excluding tests/)', 'out': '\n'.join(hits) or '(no matches)'})
    cb, crev = clone('coreboot', 'https://review.coreboot.org/coreboot.git', sparse=['src/security/vboot'])
    hits = grep(os.path.join(cb, 'src/security/vboot'), PAT + r'|RSA|ECDSA', globs=('Kconfig', '*.c', '*.h', 'Makefile*'))
    ev.append({'source': f'coreboot {crev} src/security/vboot: grep -rniE "{PAT}|RSA|ECDSA"', 'out': '\n'.join(hits) or '(no matches)'})
    write_result('vboot', f'vboot_reference HEAD {vrev} (no release tags); coreboot {crev}', {
        'LMS': 'no', 'XMSS': 'no',
        'ML-DSA-87': 'no for vboot firmware/kernel keys (vb2 signature algorithms are RSA-1024..8192 only); '
                     'the optional AVB path compiles AOSP libavb, whose ML-DSA verify backend is a stub that always fails',
    }, ev, False, notes='source-only: nothing PQ to round-trip.')


if __name__ == '__main__':
    main()
