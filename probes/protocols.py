#!/usr/bin/env python3
"""Protocol-level CNSA 2.0 probes, verified by running real handshakes / operations (not by reading docs).

  protocols.py --openssl BIN [--go-client BIN] [--ssh BIN] --out results/protocols-<tag>.json

Probes (each records ok / fail / unavailable with the evidence line):
 * openssl TLS 1.3 self-handshake, group MLKEM1024 (pure) and SecP384r1MLKEM1024 (hybrid), ML-DSA-87 server cert
 * openssl X.509: ML-DSA-87 self-signed certificate generate + verify
 * openssl CMS: ML-DSA-87 sign + verify; ML-KEM-1024 CMS KEMRecipientInfo encrypt + decrypt
 * Go crypto/tls client against the openssl server, group SecP384r1MLKEM1024 (server cert ECDSA P-384, as Go has no ML-DSA)
 * OpenSSH: which KEX / key types are offered (`ssh -Q kex`, `ssh -Q key`)
"""
import argparse, json, os, re, socket, subprocess, tempfile, time


def sh(cmd, inp=None, timeout=60, env=None):
    p = subprocess.run(cmd, shell=True, input=inp, capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, p.stdout + p.stderr


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def tls_probe(ossl, d, group, keytype, client='openssl', go_client=None):
    key, crt = os.path.join(d, f'{keytype}.key'), os.path.join(d, f'{keytype}.crt')
    if not os.path.exists(crt):
        alg = {'mldsa87': 'ML-DSA-87', 'p384': 'EC -pkeyopt ec_paramgen_curve:P-384'}[keytype]
        rc, out = sh(f'{ossl} req -x509 -newkey {alg} -keyout {key} -out {crt} -nodes -days 2 -subj /CN=probe')
        if rc:
            return {'result': 'unavailable', 'evidence': out.strip()[-300:]}
    port = free_port()
    srv = subprocess.Popen(f'{ossl} s_server -accept {port} -cert {crt} -key {key} -tls1_3 -groups {group} -www -quiet',
                           shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(1.0)
    try:
        if client == 'openssl':
            rc, out = sh(f'{ossl} s_client -connect 127.0.0.1:{port} -tls1_3 -groups {group} -brief', inp='', timeout=20)
            m = re.search(r'Negotiated TLS1.3 group: (\S+)', out) or re.search(r'Server Temp Key: (\S+)', out)
            sig = re.search(r'(?:Peer s|S)ignature type: (\S+)', out)
            ok = rc == 0 and m is not None and m.group(1).rstrip(',').lower() == group.lower()
            return {'result': 'ok' if ok else 'fail', 'group': m.group(1) if m else None,
                    'peer_signature': sig.group(1) if sig else None, 'evidence': out.strip()[-400:]}
        rc, out = sh(f'{go_client} 127.0.0.1:{port} {group}', timeout=20)
        ok = rc == 0 and f'group={group}' in out
        return {'result': 'ok' if ok else 'fail', 'evidence': out.strip()[-400:]}
    finally:
        srv.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--openssl'); ap.add_argument('--go-client'); ap.add_argument('--ssh')
    ap.add_argument('--ssh-only', action='store_true')
    ap.add_argument('--tag', required=True); ap.add_argument('--out', required=True)
    a = ap.parse_args()
    R = {'tag': a.tag, 'probes': {}}
    if not a.ssh_only:
        _, R['openssl_version'] = sh(f'{a.openssl} version')
    with tempfile.TemporaryDirectory() as d:
      if not a.ssh_only:
          for g in ('MLKEM1024', 'SecP384r1MLKEM1024'):
              R['probes'][f'tls13.openssl.{g}.mldsa87'] = tls_probe(a.openssl, d, g, 'mldsa87')
          # X.509 and CMS
          k, c = os.path.join(d, 'mldsa87.key'), os.path.join(d, 'mldsa87.crt')
          rc, out = sh(f'{a.openssl} verify -CAfile {c} {c}')
          R['probes']['x509.openssl.mldsa87.verify'] = {'result': 'ok' if rc == 0 else 'fail', 'evidence': out.strip()[-200:]}
          msg = os.path.join(d, 'msg.txt'); open(msg, 'w').write('cnsa2 probe\n')
          rc, out = sh(f'{a.openssl} cms -sign -in {msg} -signer {c} -inkey {k} -md SHA512 -binary -nodetach -outform DER -out {d}/s.der -nosmimecap && '
                       f'{a.openssl} cms -verify -in {d}/s.der -inform DER -CAfile {c} -binary -out /dev/null')
          R['probes']['cms.openssl.mldsa87.sign_verify'] = {'result': 'ok' if rc == 0 else 'fail', 'evidence': out.strip()[-200:], 'note': 'explicit -md SHA512 (RFC 9882)'}
          rc2, out2 = sh(f'{a.openssl} cms -sign -in {msg} -signer {c} -inkey {k} -binary -nodetach -outform DER -out {d}/s2.der -nosmimecap')
          R['probes']['cms.openssl.mldsa87.default_digest'] = {'result': 'ok' if rc2 == 0 else 'fail', 'evidence': out2.strip()[-200:]}
          rc, out = sh(f'{a.openssl} req -x509 -newkey ML-KEM-1024 -keyout {d}/kem.key -out {d}/kem.crt -nodes -days 2 -subj /CN=kem -CA {c} -CAkey {k} 2>&1 && '
                       f'{a.openssl} cms -encrypt -in {msg} -recip {d}/kem.crt -aes-256-gcm -outform DER -out {d}/e.der && '
                       f'{a.openssl} cms -decrypt -in {d}/e.der -inform DER -recip {d}/kem.crt -inkey {d}/kem.key')
          R['probes']['cms.openssl.mlkem1024.kemri'] = {'result': 'ok' if rc == 0 and 'cnsa2 probe' in out else 'fail', 'evidence': out.strip()[-300:]}
          if a.go_client:
              R['probes']['tls13.go-client.SecP384r1MLKEM1024'] = tls_probe(a.openssl, d, 'SecP384r1MLKEM1024', 'p384', 'go', a.go_client)
              R['probes']['tls13.go-client.MLKEM1024'] = tls_probe(a.openssl, d, 'MLKEM1024', 'p384', 'go', a.go_client)
    if a.ssh:
        _, kex = sh(f'{a.ssh} -Q kex'); _, keys = sh(f'{a.ssh} -Q key'); _, ver = sh(f'{a.ssh} -V')
        pq_kex = [x for x in kex.split() if 'mlkem' in x or 'sntrup' in x]
        R['probes']['ssh.kex.pq'] = {'result': 'ok' if any('mlkem1024' in x for x in pq_kex) else 'no-cnsa-kex',
                                     'offered': pq_kex, 'version': ver.strip()}
        R['probes']['ssh.key.mldsa'] = {'result': 'ok' if any('mldsa87' in x for x in keys.split()) else 'no-mldsa87',
                                        'offered': [x for x in keys.split() if 'mldsa' in x]}
    os.makedirs(os.path.dirname(a.out) or '.', exist_ok=True)
    json.dump(R, open(a.out, 'w'), indent=1)
    for k, v in R['probes'].items():
        print(f"{k:45s} {v['result']}")


if __name__ == '__main__':
    main()
