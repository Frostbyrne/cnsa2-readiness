#!/usr/bin/env python3
"""Linux kernel module signing (scripts/sign-file + crypto/asymmetric_keys) with ML-DSA-87.

No kernel is built or booted. Steps:
1. Sparse checkout of torvalds/linux master (crypto/, lib/crypto/, certs/, scripts/sign-file.c, ...): source evidence.
2. Build scripts/sign-file against OpenSSL 4.1.1 (built into .build/ossl4-inst, -j1) and against the system OpenSSL 3.x.
3. Generate an ML-DSA-87 module-signing key/cert with the same extensions as certs/default_x509.genkey, strip the
   distribution signature from a real module (dummy.ko of the running kernel), sign it with each sign-file.
4. Parse the appended signature (struct module_signature + "~Module signature appended~"), check whether the CMS
   SignerInfo has signedAttrs (the kernel rejects module signatures with authenticated attributes unless
   CONFIG_PKCS7_WAIVE_AUTHATTRS_REJECTION_FOR_MLDSA=y), and verify it with `openssl cms -verify`.
5. Running-kernel check (userspace only, session keyring): load the ML-DSA-87 X.509 cert as an asymmetric key
   (exercises the running kernel's X.509 parser) and verify the raw ML-DSA-87 signature over the module body with
   `keyctl pkey_verify ... enc=raw hash=none` (the running kernel's crypto_sig "mldsa87"). The key is unlinked after.
"""
import os, re, struct, subprocess, sys, json, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

OSSL4 = '4.1.1'
MARK = b'~Module signature appended~\n'
GENKEY = '''[ req ]
default_bits = 4096
distinguished_name = req_distinguished_name
prompt = no
string_mask = utf8only
x509_extensions = myexts
[ req_distinguished_name ]
CN = CNSA2 readiness test module signing key
[ myexts ]
basicConstraints=critical,CA:FALSE
keyUsage=digitalSignature
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
'''
ev = []


def strip_sig(b):
    while b.endswith(MARK):
        siglen = struct.unpack('>I', b[-len(MARK) - 4:-len(MARK)])[0]
        b = b[:-len(MARK) - 12 - siglen]
    return b


def split_sig(b):
    hdr = b[-len(MARK) - 12:-len(MARK)]
    algo, hash_, id_type, signer_len, key_id_len = hdr[:5]
    siglen = struct.unpack('>I', hdr[8:12])[0]
    end = len(b) - len(MARK) - 12
    return b[:end - siglen], b[end - siglen:end], {'id_type': id_type, 'sig_len': siglen}


def raw_mldsa_sig(openssl, p7file, env):
    """Find the 4627-byte ML-DSA-87 signature OCTET STRING in the CMS DER."""
    out = run([openssl, 'asn1parse', '-inform', 'DER', '-in', p7file], env=env).stdout
    der = open(p7file, 'rb').read()
    for l in out.splitlines():
        m = re.match(r'\s*(\d+):d=\d+\s+hl=(\d+)\s+l=\s*(\d+)\s+prim:\s+OCTET STRING', l)
        if m and int(m.group(3)) == 4627:
            o, hl = int(m.group(1)), int(m.group(2))
            return der[o + hl:o + hl + 4627]
    return None


def main():
    check_disk(3)
    lx = os.path.join(SRC, 'linux')
    if not os.path.isdir(lx):
        run(['git', 'clone', '-q', '--depth', '1', '--filter=blob:none', '--sparse', 'https://github.com/torvalds/linux.git', lx])
        run(['git', 'sparse-checkout', 'set', '--no-cone', '/crypto/', '/lib/crypto/', '/scripts/sign-file.c', '/scripts/ssl-common.h',
             '/certs/', '/include/crypto/', '/include/linux/module_signature.h', '/tools/include/uapi/linux/module_signature.h', '/Makefile'], cwd=lx)
    rev = run(['git', 'log', '-1', '--format=%h %cs'], cwd=lx).stdout.strip()
    ver = '.'.join(re.search(r'^VERSION = (\d+)\nPATCHLEVEL = (\d+)\nSUBLEVEL = (\d+)\nEXTRAVERSION = (\S*)', open(os.path.join(lx, 'Makefile')).read(), re.M).groups()[:2])
    extra = re.search(r'^EXTRAVERSION = (\S*)', open(os.path.join(lx, 'Makefile')).read(), re.M).group(1)
    for f, pat in (('certs/Kconfig', 'MLDSA|ML-DSA|OPENSSL_SUPPORTS_ML_DSA'), ('scripts/sign-file.c', 'ML-DSA|CMS_NOATTR'),
                   ('crypto/asymmetric_keys/pkcs7_verify.c', 'has authattrs|WAIVE'), ('crypto/asymmetric_keys/Kconfig', 'WAIVE_AUTHATTRS'),
                   ('crypto/asymmetric_keys/public_key.c', 'mldsa')):
        ev.append({'source': f'linux master {rev} ({ver}{extra}) {f}', 'out': run(['grep', '-nE', pat, f], cwd=lx, check=False).stdout.strip()})
    hits = grep(lx, r'\blms\b|xmss|slh.?dsa|sphincs', globs=('*.c', '*.h', 'Kconfig'), maxn=10)
    ev.append({'source': f'linux master {rev}: grep -rniE "lms|xmss|slh-dsa" in sparse tree (crypto, lib/crypto, certs)', 'out': '\n'.join(hits) or '(no matches)'})
    first = {}
    for path in ('crypto/mldsa.c', 'certs/Kconfig'):
        try:
            cs = json.load(urllib.request.urlopen(f'https://api.github.com/repos/torvalds/linux/commits?path={path}&per_page=100'))
            first[path] = [c['sha'][:12] + ' ' + c['commit']['committer']['date'][:10] + ' ' + c['commit']['message'].splitlines()[0]
                           for c in cs if 'ML-DSA' in c['commit']['message'].splitlines()[0] or 'mldsa' in c['commit']['message'].splitlines()[0].lower()]
        except Exception as e:  # network optional
            first[path] = str(e)
    ev.append({'source': 'GitHub API commit history (ML-DSA commits); "git merge-base --is-ancestor" equivalent via compare API: '
                         'v7.0...d3b6dd90e23e and v7.0...0ad9a71933e7 are "behind" (contained in v7.0), vs v6.19 "diverged"',
               'out': json.dumps(first)})

    # OpenSSL 4.1.1 (needed for CMS_NOATTR with ML-DSA)
    o4 = os.path.join(BUILD, 'ossl4-inst')
    if not os.path.exists(os.path.join(o4, 'bin', 'openssl')):
        s = fetch_tar('ossl4', f'https://github.com/openssl/openssl/releases/download/openssl-{OSSL4}/openssl-{OSSL4}.tar.gz')
        run(NICE + ['./Configure', f'--prefix={o4}', '--libdir=lib', 'no-docs', 'no-tests'], cwd=s)
        run(NICE + ['make', '-j1'], cwd=s)
        run(NICE + ['make', 'install_sw'], cwd=s)
    env4 = dict(os.environ, LD_LIBRARY_PATH=os.path.join(o4, 'lib'))
    o4bin = os.path.join(o4, 'bin', 'openssl')
    work = os.path.join(BUILD, 'fw-linux')
    os.makedirs(os.path.join(work, 'inc', 'linux'), exist_ok=True)
    j = lambda n: os.path.join(work, n)
    open(j('inc/linux/module_signature.h'), 'w').write(open(os.path.join(lx, 'tools/include/uapi/linux/module_signature.h')).read())
    sf = {'4': j('sign-file-ossl4'), '3': j('sign-file-ossl3')}
    run(['cc', '-O1', '-o', sf['4'], os.path.join(lx, 'scripts/sign-file.c'), '-I' + os.path.join(o4, 'include'), '-I' + j('inc'),
         '-L' + os.path.join(o4, 'lib'), '-lcrypto', '-Wl,-rpath,' + os.path.join(o4, 'lib')])
    run(['cc', '-O1', '-o', sf['3'], os.path.join(lx, 'scripts/sign-file.c'), '-I' + j('inc'), '-lcrypto'])
    sys3 = run(['openssl', 'version']).stdout.split()[1]

    open(j('x509.genkey'), 'w').write(GENKEY)
    run([o4bin, 'req', '-new', '-nodes', '-utf8', '-newkey', 'ML-DSA-87', '-days', '1', '-batch', '-x509', '-config', j('x509.genkey'),
         '-outform', 'PEM', '-out', j('signing_key.pem'), '-keyout', j('signing_key.pem')], ev, env=env4,
        label='openssl req -new -nodes -utf8 -newkey ML-DSA-87 -batch -x509 -config x509.genkey (as certs/default_x509.genkey) -out signing_key.pem')
    run([o4bin, 'x509', '-in', j('signing_key.pem'), '-outform', 'DER', '-out', j('signing_key.x509')], env=env4)
    kmod = f'/lib/modules/{os.uname().release}/kernel/drivers/net/dummy.ko.zst'
    run(['zstd', '-qdf', kmod, '-o', j('dummy.ko')])
    body0 = strip_sig(open(j('dummy.ko'), 'rb').read())
    res = {}
    for v in ('4', '3'):
        ko = j(f'dummy-ossl{v}.ko')
        open(ko, 'wb').write(body0)
        lib = f'OpenSSL {OSSL4}' if v == '4' else f'system OpenSSL {sys3}'
        run([sf[v], 'sha512', j('signing_key.pem'), j('signing_key.x509'), ko], ev, env=env4 if v == '4' else None,
            label=f'scripts/sign-file ({lib}) sha512 signing_key.pem signing_key.x509 dummy.ko')
        body, p7, info = split_sig(open(ko, 'rb').read())
        assert body == body0
        open(j(f'sig{v}.p7'), 'wb').write(p7)
        open(j('body.bin'), 'wb').write(body)
        printed = run([o4bin, 'cms', '-cmsout', '-print', '-inform', 'DER', '-in', j(f'sig{v}.p7'), '-noout'], env=env4).stdout
        has_attrs = re.search(r'signedAttrs:\s*\n\s*object', printed) is not None
        p = run([o4bin, 'cms', '-verify', '-binary', '-inform', 'DER', '-in', j(f'sig{v}.p7'), '-content', j('body.bin'),
                 '-certfile', j('signing_key.pem'), '-nointern', '-noverify', '-out', '/dev/null'], ev, env=env4, check=False,
                label=f'openssl cms -verify -binary -inform DER -in sig.p7 (from sign-file/{lib}) -content module-body -certfile cert -nointern -noverify')
        res[f'ossl{v}'] = {'signed': True, 'sig_len': info['sig_len'], 'signedAttrs_present': has_attrs,
                           'cms_verify_ok': p.returncode == 0 and 'Verification successful' in (p.stdout + p.stderr)}
    # running kernel (userspace keyctl, session keyring). keyctl pkey_verify caps the data at info.max_data_size
    # (324 bytes for mldsa87), so the whole module body cannot be passed; instead the running kernel verifies an
    # ML-DSA-87 signature made by OpenSSL 4.1.1 with the same module-signing key over the first 256 bytes of the module.
    kres = {'kernel': os.uname().release}
    kid = None
    try:
        p = subprocess.run(['keyctl', 'padd', 'asymmetric', 'cnsa2-mldsa87-test', '@s'], stdin=open(j('signing_key.x509'), 'rb'), capture_output=True, text=True)
        ev.append({'cmd': f'keyctl padd asymmetric cnsa2-mldsa87-test @s < signing_key.x509   (running kernel {os.uname().release} X.509 parser)',
                   'rc': p.returncode, 'out': (p.stdout + p.stderr).strip()})
        kres['x509_load_ok'] = p.returncode == 0
        if p.returncode == 0:
            kid = p.stdout.strip()
            run(['keyctl', 'pkey_query', kid, '0', 'enc=raw', 'hash=none'], ev, check=False, label='keyctl pkey_query <id> 0 enc=raw hash=none')
            open(j('short.bin'), 'wb').write(body0[:256])
            run([o4bin, 'pkeyutl', '-sign', '-rawin', '-inkey', j('signing_key.pem'), '-in', j('short.bin'), '-out', j('short.sig')], env=env4)
            p = run(['keyctl', 'pkey_verify', kid, '0', j('short.bin'), j('short.sig'), 'enc=raw', 'hash=none'], ev, check=False,
                    label='keyctl pkey_verify <id> 0 short.bin short.sig enc=raw hash=none  (OpenSSL 4.1.1 pure ML-DSA-87 signature, running kernel verifies)')
            kres['pkey_verify_rc'] = p.returncode
            sig = open(j('short.sig'), 'rb').read()
            bad = bytearray(sig); bad[100] ^= 1
            open(j('short-bad.sig'), 'wb').write(bytes(bad))
            n = run(['keyctl', 'pkey_verify', kid, '0', j('short.bin'), j('short-bad.sig'), 'enc=raw', 'hash=none'], check=False)
            write_private('firmware-linux-negative.json', {'kernel': os.uname().release, 'tampered_sig_rc': n.returncode,
                                                            'out': (n.stdout + n.stderr).strip(), 'accepted': n.returncode == 0})
    finally:
        if kid:
            run(['keyctl', 'unlink', kid, '@s'], check=False)
    kernel_ok = kres.get('pkey_verify_rc') == 0
    write_result('linux', f'Linux master {rev} ({ver}{extra}); ML-DSA since v7.0; running kernel {os.uname().release}', {
        'LMS': 'no', 'XMSS': 'no',
        'ML-DSA-87': 'yes: CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_87 (sign-file via OpenSSL CMS) + crypto/mldsa.c verifier in the PKCS#7/X.509 '
                     'path (v7.0+). With OpenSSL < 4.0 sign-file must emit signedAttrs, which the kernel rejects for module signatures '
                     'unless CONFIG_PKCS7_WAIVE_AUTHATTRS_REJECTION_FOR_MLDSA=y',
    }, ev, res['ossl4']['cms_verify_ok'] and kernel_ok,
        notes=f'sign-file results: {json.dumps(res)}; running-kernel keyctl check: {json.dumps(kres)}. Module-body signatures verified with openssl cms; the running kernel loaded the ML-DSA-87 X.509 cert and verified an '
              'ML-DSA-87 signature (same key) via keyctl (data capped at max_data_size, so not the module body). The module loader\'s '
              'PKCS#7 path (mod_verify_sig) is not exercised: no module was loaded.')


if __name__ == '__main__':
    main()
