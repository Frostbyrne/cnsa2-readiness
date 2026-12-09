#!/usr/bin/env python3
"""UEFI Secure Boot signing/verification: sbsigntools (sbsign/sbverify) and rhboot/shim.

* Builds sbsigntools HEAD (git.kernel.org jejb/sbsigntools) against the system OpenSSL (needs ML-DSA, i.e. >= 3.5).
  Local build tweaks (in .build only): ccan submodule from the GitHub mirror, gnu-efi headers from ncroxon/gnu-efi,
  configure.ac crt0 check skipped (only needed for the test suite), -Werror dropped (new-GCC warning in image.c).
* Signs systemd-boot's PE/COFF image (copied from /usr/lib/systemd/boot/efi) with an RSA-2048 control key and
  with an ML-DSA-87 key/self-signed certificate; verifies with sbverify.
* shim 16.1: source evidence (bundled Cryptlib/OpenSSL version, Authenticode verification path).
"""
import os, shutil, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

SHIM = '16.1'
ev = []


def build_sbsign():
    d = os.path.join(SRC, 'sbsign')
    if os.path.exists(os.path.join(d, 'src', 'sbsign')):
        return d
    if not os.path.isdir(d):
        run(['git', 'clone', '-q', '--depth', '1', 'https://git.kernel.org/pub/scm/linux/kernel/git/jejb/sbsigntools.git', d])
    run(['git', 'submodule', 'set-url', 'lib/ccan.git', 'https://github.com/rustyrussell/ccan.git'], cwd=d)
    run(['git', 'submodule', 'update', '--init', '--depth', '1'], cwd=d)
    g = os.path.join(SRC, 'gnu-efi')
    if not os.path.isdir(g):
        run(['git', 'clone', '-q', '--depth', '1', 'https://github.com/ncroxon/gnu-efi.git', g])
    s = open(os.path.join(d, 'configure.ac')).read()
    s = s.replace('if test -z "$CRTPATH"; then\n   AC_MSG_ERROR([cannot find the gnu-efi crt path])\nfi', 'CRTPATH=/nonexistent')
    s = s.replace('EFI_CPPFLAGS="-I/usr/include/efi -I/usr/include/efi/$EFI_ARCH', f'EFI_CPPFLAGS="-I{g}/inc -I{g}/inc/$EFI_ARCH')
    open(os.path.join(d, 'configure.ac'), 'w').write(s)
    run(NICE + ['./autogen.sh'], cwd=d)
    run(NICE + ['./configure'], cwd=d)
    mk = os.path.join(d, 'src', 'Makefile')
    open(mk, 'w').write(open(mk).read().replace('-Werror', ''))
    run(NICE + ['make', '-j1', '-C', 'lib/ccan'], cwd=d)
    run(NICE + ['make', '-j1', '-C', 'src', 'sbsign', 'sbverify'], cwd=d)
    return d


def main():
    check_disk(1)
    d = build_sbsign()
    rev = run(['git', 'log', '-1', '--format=%h %cs'], cwd=d).stdout.strip()
    sbsign, sbverify = os.path.join(d, 'src', 'sbsign'), os.path.join(d, 'src', 'sbverify')
    ev.append({'cmd': 'openssl version', 'out': run(['openssl', 'version']).stdout.strip()})
    p = run(['grep', '-n', 'PKCS7_sign\\|PKCS7_add_signature\\|PKCS7_sign_add_signer', 'src/sbsign.c', 'src/idc.c'], cwd=d, check=False)
    ev.append({'source': f'sbsigntools {rev} src/sbsign.c, src/idc.c (legacy PKCS7_* API, not CMS)', 'out': p.stdout.strip()})
    work = os.path.join(BUILD, 'fw-sbsign')
    os.makedirs(work, exist_ok=True)
    j = lambda n: os.path.join(work, n)
    efi = '/usr/lib/systemd/boot/efi/systemd-bootx64.efi'
    shutil.copy(efi, j('in.efi'))
    for alg, newkey in (('rsa', 'rsa:2048'), ('mldsa87', 'ML-DSA-87')):
        run(['openssl', 'req', '-x509', '-newkey', newkey, '-keyout', j(f'{alg}.key'), '-nodes', '-subj', f'/CN=test-db-{alg}',
             '-days', '1', '-out', j(f'{alg}.crt')])
    res = {}
    for alg in ('rsa', 'mldsa87'):
        if os.path.exists(j(f'{alg}.efi')):
            os.remove(j(f'{alg}.efi'))
        p = run([sbsign, '--key', j(f'{alg}.key'), '--cert', j(f'{alg}.crt'), '--output', j(f'{alg}.efi'), j('in.efi')], ev, check=False,
                label=f'sbsign --key {alg}.key --cert {alg}.crt --output {alg}.efi systemd-bootx64.efi')
        res[f'sign_{alg}'] = p.returncode == 0
        if p.returncode == 0:
            p = run([sbverify, '--cert', j(f'{alg}.crt'), j(f'{alg}.efi')], ev, check=False, label=f'sbverify --cert {alg}.crt {alg}.efi')
            res[f'verify_{alg}'] = p.returncode == 0

    shim = fetch_tar('shim', f'https://codeload.github.com/rhboot/shim/tar.gz/refs/tags/{SHIM}')
    p = run(['grep', '-n', 'OPENSSL_VERSION_TEXT', 'Cryptlib/Include/openssl/opensslv.h'], cwd=shim, check=False)
    ev.append({'source': f'shim {SHIM} Cryptlib/Include/openssl/opensslv.h', 'out': p.stdout.strip()})
    hits = grep(shim, r'ml.?dsa|mldsa|dilithium|\blms\b|xmss', globs=('*.c', '*.h', 'Makefile', '*.md'), exclude=('gnu-efi',))
    ev.append({'source': f'shim {SHIM}: grep -rniE "ml.?dsa|mldsa|dilithium|lms|xmss"', 'out': '\n'.join(hits) or '(no matches)'})
    write_result('sbsign_shim', f'sbsigntools git {rev} (OpenSSL {run(["openssl", "version"]).stdout.split()[1]}); shim {SHIM}', {
        'LMS': 'no', 'XMSS': 'no',
        'ML-DSA-87': 'no: sbsign fails with an ML-DSA-87 key ("PKCS7_SIGNER_INFO_set: signing not supported for this key type"); '
                     'shim verifies Authenticode with a bundled OpenSSL 1.0.2k-based Cryptlib (no ML-DSA); UEFI db/Authenticode has no PQ profile',
    }, ev, False, notes=f'results: {res} (RSA-2048 control signs and verifies).')


if __name__ == '__main__':
    main()
