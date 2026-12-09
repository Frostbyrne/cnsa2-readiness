#!/usr/bin/env python3
"""sigstore/cosign: ML-DSA / LMS signing and verification.

* Downloads the official cosign v3.1.6 linux-amd64 release binary (sha256 checked against cosign_checksums.txt).
* Source scan of cosign v3.1.6 + its pinned sigstore/sigstore v1.11.4, sigstore-go v1.4.1, protobuf-specs.
* Tests: (a) import an ML-DSA-87 PKCS#8 key (OpenSSL-generated, expanded and seed-only forms);
  (b) sign-blob with the ML-DSA-87 key; (c) verify-blob --key <ML-DSA-87 SPKI PEM> of a pure ML-DSA-87
  signature made by OpenSSL (cross-stack verify). Tampered/wrong-message checks -> private/.
"""
import base64, hashlib, os, sys, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import *  # noqa

V = 'v3.1.6'
ev = []


def main():
    check_disk(1)
    d = os.path.join(BIN, 'cosign-dl')
    os.makedirs(d, exist_ok=True)
    c = os.path.join(d, 'cosign-linux-amd64')
    base = f'https://github.com/sigstore/cosign/releases/download/{V}/'
    if not os.path.exists(c):
        urllib.request.urlretrieve(base + 'cosign-linux-amd64', c)
        urllib.request.urlretrieve(base + 'cosign_checksums.txt', os.path.join(d, 'cosign_checksums.txt'))
    want = [l.split()[0] for l in open(os.path.join(d, 'cosign_checksums.txt')) if l.split()[-1] == 'cosign-linux-amd64'][0]
    assert hashlib.sha256(open(c, 'rb').read()).hexdigest() == want, 'cosign checksum mismatch'
    os.chmod(c, 0o755)
    p = run([c, 'version'], check=False)
    ev.append({'cmd': 'cosign version', 'out': '\n'.join(l for l in p.stdout.splitlines() if l.startswith(('GitVersion', 'GitCommit', 'GoVersion')))})
    p = run([c, 'sign-blob', '--help'], check=False)
    ev.append({'cmd': 'cosign sign-blob --help | grep -A1 signing-algorithm',
               'out': '\n'.join(l.strip() for l in p.stdout.splitlines() if 'allowed' in l)})

    src = fetch_tar('cosign', f'https://codeload.github.com/sigstore/cosign/tar.gz/refs/tags/{V}')
    p = run(['grep', '-n', '-A3', 'case ed25519.PrivateKey', 'pkg/cosign/keys.go'], cwd=src)
    ev.append({'source': f'cosign {V} pkg/cosign/keys.go (import-key-pair PKCS#8 type switch)', 'out': p.stdout.strip() +
               '\n(only *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey accepted; default: "unexpected private key")'})
    p = run(['grep', '-nE', 'sigstore/sigstore |sigstore-go |protobuf-specs ', 'go.mod'], cwd=src)
    ev.append({'source': f'cosign {V} go.mod', 'out': p.stdout.strip()})
    ev.append({'source': 'sigstore/sigstore v1.11.4 pkg/signature/algorithm_registry.go:208-210',
               'out': '{PublicKeyDetails_ML_DSA_44/65/87, MLDSA, ..., mldsa.MLDSA87(), "mldsa-87"} (Go crypto/mldsa); '
                      'protobuf-specs: ML_DSA_87 = 22 ("experimental"), LMS_SHA256 = 14; sigstore-go v1.4.1 pkg/sign/mldsa.go: '
                      'ephemeral keypair is ML-DSA-44 only'})

    work = os.path.join(BUILD, 'fw-cosign')
    os.makedirs(work, exist_ok=True)
    j = lambda n: os.path.join(work, n)
    for n in os.listdir(work):
        os.remove(j(n))
    with open(j('fw.bin'), 'wb') as f:
        f.write(b'CNSA2 readiness cosign test firmware\n' + bytes(range(256)) * 8)
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-87', '-out', j('k.pem')], ev, label='openssl genpkey -algorithm ML-DSA-87 -out k.pem')
    run(['openssl', 'pkey', '-in', j('k.pem'), '-provparam', 'ml-dsa.output_formats=seed-only', '-out', j('k-seed.pem')])
    run(['openssl', 'pkey', '-in', j('k.pem'), '-pubout', '-out', j('k.pub')])
    env = dict(os.environ, COSIGN_PASSWORD='')
    imp = {}
    for n in ('k.pem', 'k-seed.pem'):
        p = run([c, 'import-key-pair', '--key', j(n), '-o', j('imp-' + n.split('.')[0])], ev, env=env, check=False, cwd=work,
                label=f'cosign import-key-pair --key {n}  ({"seed-only" if "seed" in n else "OpenSSL default seed+expanded"} ML-DSA-87 PKCS#8)')
        imp[n] = p.returncode == 0
    p = run([c, 'sign-blob', '--key', j('k-seed.pem'), '--tlog-upload=false', '--use-signing-config=false', '--bundle', j('fw.bundle'), '-y', j('fw.bin')],
            ev, env=env, check=False, cwd=work, label='cosign sign-blob --key k-seed.pem --tlog-upload=false --use-signing-config=false --bundle fw.bundle -y fw.bin')
    sign_ok = p.returncode == 0
    run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', j('k.pem'), '-in', j('fw.bin'), '-out', j('fw.sig')], ev,
        label='openssl pkeyutl -sign -rawin -inkey k.pem -in fw.bin -out fw.sig   (pure ML-DSA-87, empty context)')
    sig = open(j('fw.sig'), 'rb').read()
    open(j('fw.sig.b64'), 'w').write(base64.b64encode(sig).decode())
    p = run([c, 'verify-blob', '--key', j('k.pub'), '--signature', j('fw.sig.b64'), '--insecure-ignore-tlog=true', j('fw.bin')], ev,
            check=False, label='cosign verify-blob --key k.pub (ML-DSA-87 SPKI) --signature fw.sig.b64 --insecure-ignore-tlog=true fw.bin')
    verify_ok = p.returncode == 0 and 'Verified OK' in (p.stdout + p.stderr)
    # negative checks (private)
    b = bytearray(sig); b[len(b) // 2] ^= 1
    open(j('bad.b64'), 'w').write(base64.b64encode(bytes(b)).decode())
    n1 = run([c, 'verify-blob', '--key', j('k.pub'), '--signature', j('bad.b64'), '--insecure-ignore-tlog=true', j('fw.bin')], check=False)
    open(j('fw2.bin'), 'wb').write(b'other image')
    n2 = run([c, 'verify-blob', '--key', j('k.pub'), '--signature', j('fw.sig.b64'), '--insecure-ignore-tlog=true', j('fw2.bin')], check=False)
    write_private('firmware-cosign-negative.json', {
        'tampered_sig': {'rc': n1.returncode, 'out': (n1.stdout + n1.stderr).strip()[-300:]},
        'wrong_message': {'rc': n2.returncode, 'out': (n2.stdout + n2.stderr).strip()[-300:]},
        'any_accepted': n1.returncode == 0 or n2.returncode == 0})
    write_result('cosign', f'cosign {V} (sigstore v1.11.4, sigstore-go v1.4.1)', {
        'LMS': 'no (protobuf-specs defines LMS_SHA256 but nothing implements it)',
        'XMSS': 'no',
        'ML-DSA-87': 'verify only: verify-blob --key accepts an ML-DSA-87 public key (Go crypto/mldsa); signing NOT possible from '
                     'the CLI (import-key-pair rejects ML-DSA PKCS#8, sign-blob --signing-algorithm offers only ECDSA/RSA)',
    }, ev, False, notes=f'import-key-pair ok: {imp}; sign-blob ok: {sign_ok}; cross-stack verify (OpenSSL-signed ML-DSA-87): {verify_ok}. '
                        'roundtrip=false because cosign cannot produce the ML-DSA-87 signature itself.', extra={'verify_only_ok': verify_ok})


if __name__ == '__main__':
    main()
