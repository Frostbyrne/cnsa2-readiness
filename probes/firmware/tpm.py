#!/usr/bin/env python3
"""TPM 2.0 software stack: libtpms (engine used by swtpm), swtpm, tpm2-tss, tpm2-tools.

* Builds libtpms v0.10.3 (latest release; library + headers only, -j1) and asks an in-process TPM 2.0 for its
  algorithms: TPMLIB_GetInfo (spec revision, runtime algorithms) and a real TPM2_Startup + TPM2_GetCapability(TPM_CAP_ALGS)
  (probes/firmware/tools/libtpms_algs.c). Also runs it against the system libtpms if present.
* Source scan of the release tarballs and current default branches of libtpms, swtpm, tpm2-tss, tpm2-tools for
  ML-DSA / ML-KEM / LMS / XMSS algorithm IDs.
"""
import json, os, sys, tempfile, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

REL = {'libtpms': ('stefanberger/libtpms', 'v0.10.3'), 'swtpm': ('stefanberger/swtpm', 'v0.10.2'),
       'tss': ('tpm2-software/tpm2-tss', '4.1.7'), 'tools': ('tpm2-software/tpm2-tools', '5.8')}
PAT = r'MLDSA|ML_DSA|MLKEM|ML_KEM|ALG_LMS|ALG_XMSS|HASH_MLDSA'
NAMES = {0x0001: 'RSA', 0x0004: 'SHA1', 0x000B: 'SHA256', 0x000C: 'SHA384', 0x000D: 'SHA512', 0x0018: 'ECDSA', 0x0023: 'ECC',
         0x0006: 'AES', 0x0014: 'RSASSA', 0x0016: 'RSAPSS', 0x0070: 'LMS', 0x0071: 'XMSS'}
ev = []


def main():
    check_disk(2)
    for k, (repo, tag) in REL.items():
        d = fetch_tar(k, f'https://codeload.github.com/{repo}/tar.gz/refs/tags/{tag}')
        hits = grep(d, PAT, globs=('*.c', '*.h', '*.py', '*.in'))
        ev.append({'source': f'{repo} {tag}: grep -rnE "{PAT}"', 'out': '\n'.join(hits) or '(no matches)'})
        sha = json.load(urllib.request.urlopen(f'https://api.github.com/repos/{repo}/commits/HEAD'))['sha']
        m = fetch_tar(f'{k}-master', f'https://codeload.github.com/{repo}/tar.gz/{sha}')
        hits = grep(m, PAT, globs=('*.c', '*.h', '*.py', '*.in'))
        ev.append({'source': f'{repo} default branch @ {sha[:12]}: grep -rnE "{PAT}"', 'out': '\n'.join(hits) or '(no matches)'})
    lt = os.path.join(SRC, 'libtpms')
    ev.append({'source': 'libtpms v0.10.3 src/tpm2/VendorInfo.h', 'out': run(['grep', '-n', 'TPM_SPEC_VERSION\\|TPM_SPEC_YEAR', 'src/tpm2/VendorInfo.h'], cwd=lt).stdout.strip()})

    inst = os.path.join(BUILD, 'libtpms-inst')
    if not os.path.exists(os.path.join(inst, 'lib', 'libtpms.so')):
        run(NICE + ['./autogen.sh', f'--prefix={inst}', '--with-openssl', '--with-tpm2', '--disable-static'], cwd=lt)
        run(NICE + ['make', '-j1', '-C', 'src'], cwd=lt)
        run(NICE + ['make', '-C', 'src', 'install'], cwd=lt)
        run(NICE + ['make', '-C', 'include', 'install'], cwd=lt)
    tool = os.path.join(TOOLS, 'libtpms_algs.c')
    builds = {'v0.10.3 (built)': ['-I' + os.path.join(inst, 'include'), '-L' + os.path.join(inst, 'lib'), '-ltpms', '-Wl,-rpath,' + os.path.join(inst, 'lib')]}
    if os.path.exists('/usr/include/libtpms/tpm_library.h'):
        builds['system'] = ['-ltpms']
    out = {}
    for name, flags in builds.items():
        exe = os.path.join(BIN, 'libtpms_algs-' + name.split()[0])
        run(['cc', '-O1', '-o', exe, tool] + flags)
        state = tempfile.mkdtemp(prefix='tpmstate-', dir=BUILD)
        r = json.loads(run([exe], env=dict(os.environ, TPM_PATH=state)).stdout)
        ids = [int(a['id'], 16) for a in r['cap_algs']]
        r['cap_alg_names'] = [NAMES.get(i, hex(i)) for i in ids]
        r['has_pq'] = any(i in (0x70, 0x71) or i > 0x44 for i in ids)
        ev.append({'cmd': f'libtpms_algs (libtpms {r["libtpms_version"]}, {name}): TPMLIB_GetInfo + TPM2_Startup + TPM2_GetCapability(TPM_CAP_ALGS)',
                   'out': json.dumps({'getcap_rc': r['getcap_rc'], 'n_algs': len(ids), 'alg_ids': [a['id'] for a in r['cap_algs']],
                                      'info': json.loads(r['info'])})})
        out[r['libtpms_version']] = r['has_pq']
    write_result('tpm', 'libtpms v0.10.3 (TPM 2.0 spec rev 1.83) / swtpm v0.10.2 / tpm2-tss 4.1.7 / tpm2-tools 5.8', {
        'LMS': 'no (libtpms profile has ALG_LMS = ALG_NO; master also defines TPM_ALG_LMS 0x0070 from the reference code, not implemented; tss/tools: no ID)',
        'XMSS': 'no (same: ALG_XMSS = ALG_NO, TPM_ALG_XMSS 0x0071 only in master)',
        'ML-DSA-87': 'no (no ML-DSA/ML-KEM algorithm IDs in any of the four projects, releases or default branches)',
    }, ev, False, notes=f'runtime TPM2_GetCapability(TPM_CAP_ALGS) on libtpms {list(out)}: any PQ/hash-based alg reported = {out}. '
                        'swtpm only wraps libtpms, so it inherits this list.')


if __name__ == '__main__':
    main()
