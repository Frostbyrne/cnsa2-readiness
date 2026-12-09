#!/usr/bin/env python3
"""TLS 1.3 CNSA 2.0 key-exchange probes for language runtimes' TLS stacks, verified by real handshakes.

  runtimes.py --openssl BIN --client KIND:TAG:PATH [--client ...] [--out-dir results]

KIND is one of
  node       PATH = node binary            node:tls, group chosen with tls.connect({ecdhCurve})
  deno       PATH = deno binary            Deno.connectTls (rustls); no group option, default offer only
  deno-node  PATH = deno binary            Deno's node:tls compatibility layer with ecdhCurve
  python     PATH = python3 binary         ssl module: set_groups()/set_ecdh_curve(), else OPENSSL_CONF Groups=
  java       PATH = JAVA_HOME              SunJSSE, group chosen with -Djdk.tls.namedGroups
  nss        PATH = dir with tstclnt and certutil (NSS libs found via LD_LIBRARY_PATH or PATH/../lib)
Writes results/protocols-runtimes-<TAG>.json per client, same shape as probes/protocols.py: {tag, probes}.

The server is `openssl s_server -www` restricted to exactly ONE group, so a completed handshake proves that
group was negotiated; the -www status page additionally lists the groups the client offered ("Supported
groups") and the shared ones. Probes, for each group G in (MLKEM1024, SecP384r1MLKEM1024):
  tls13.client.G.mldsa87-cert   server certificate ML-DSA-87 (self-signed, trusted by the client)
  tls13.client.G.p384-cert      server certificate ECDSA P-384 (isolates the key exchange)
  ok = handshake with certificate verification on, group selected through the runtime's API; "config-only" =
  only via OPENSSL_CONF (API rejects the name); "opt-in-only" = only after a library policy opt-in; "unavailable"
  = the API rejects the group name. If it only works with verification off, the result is "fail" with
  kex_ok_without_cert_verification = true.
  tls13.client.default-offer    groups the client offers with no configuration ('offered'); "ok" if a CNSA
                                2.0 group (MLKEM1024 / SecP384r1MLKEM1024) is offered by default.
"""
import argparse, json, os, re, socket, subprocess, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
CLIENTS = os.path.join(HERE, 'runtime_clients')
GROUPS = ['MLKEM1024', 'SecP384r1MLKEM1024']
NSS_NAME = {'MLKEM1024': 'MLKEM1024', 'SecP384r1MLKEM1024': 'secp384r1mlkem1024'}
ALL_GROUPS = ('MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:MLKEM768:MLKEM512:'
              'X25519:secp256r1:secp384r1:secp521r1:X448:ffdhe2048:ffdhe3072:ffdhe4096')


def sh(cmd, inp=None, timeout=60, env=None):
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), input=inp, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        return 124, ((e.stdout or b'').decode(errors='replace') if isinstance(e.stdout, bytes) else (e.stdout or '')) + '\nTIMEOUT'


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def make_certs(ossl, d):
    """per algorithm: a self-signed CA (CA:TRUE) and a leaf (CA:FALSE, SAN IP:127.0.0.1) signed by it.
    returns {name: (leaf_key, leaf_cert, ca_cert)}; clients trust ca_cert."""
    certs = {}
    for name, alg in (('mldsa87', 'ML-DSA-87'), ('p384', 'EC -pkeyopt ec_paramgen_curve:P-384')):
        ck, cc = os.path.join(d, f'{name}-ca.key'), os.path.join(d, f'{name}-ca.crt')
        k, c = os.path.join(d, f'{name}.key'), os.path.join(d, f'{name}.crt')
        rc, out = sh(f'{ossl} req -x509 -newkey {alg} -keyout {ck} -out {cc} -nodes -days 2 -subj "/CN=cnsa2 probe CA {name}" '
                     f'-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign')
        if not rc:
            rc, out = sh(f'{ossl} req -x509 -newkey {alg} -keyout {k} -out {c} -nodes -days 2 -subj /CN=127.0.0.1 -CA {cc} -CAkey {ck} '
                         f'-addext subjectAltName=IP:127.0.0.1,DNS:localhost -addext basicConstraints=critical,CA:FALSE '
                         f'-addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=serverAuth')
        if rc:
            raise SystemExit(f'cannot create {name} certificates: {out}')
        certs[name] = (k, c, cc)
    return certs


class Server:
    def __init__(self, ossl, cert, groups):
        self.port = free_port()
        k, c = cert[0], cert[1]
        self.p = subprocess.Popen([ossl, 's_server', '-accept', f'127.0.0.1:{self.port}', '-cert', c, '-key', k,
                                   '-tls1_3', '-groups', groups, '-www', '-quiet'],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=0.2).close(); break
            except OSError:
                time.sleep(0.1)

    def __enter__(self): return self

    def __exit__(self, *a):
        self.p.kill(); self.p.wait()


def parse_page(out):
    sup = re.search(r'Supported groups: (.*)', out)
    shared = re.search(r'Shared groups: (.*)', out)
    return ([g for g in sup.group(1).strip().split(':') if g] if sup else None,
            shared.group(1).strip() if shared else None)


class Client:
    """run(port, group|None, cafile, verify) -> (rc, output, route)"""
    def __init__(self, kind, path, workdir):
        self.kind, self.path, self.d = kind, path, workdir
        if kind == 'nss':
            self.db = os.path.join(workdir, 'nssdb'); os.makedirs(self.db, exist_ok=True)
            self.env = dict(os.environ)
            lib = os.path.join(os.path.dirname(path.rstrip('/')), 'lib')
            if os.path.isdir(lib):
                self.env['LD_LIBRARY_PATH'] = lib + ':' + self.env.get('LD_LIBRARY_PATH', '')
            sh([os.path.join(path, 'certutil'), '-N', '-d', f'sql:{self.db}', '--empty-password'], env=self.env)
            # second DB with an NSS policy module that opts in to pure ML-KEM-1024 in TLS key exchange (NSS turns
            # it off by default: NSS_SetAlgorithmPolicy(SEC_OID_ML_KEM_1024, 0, NSS_USE_ALG_IN_SSL_KX) in secoid.c)
            self.pdb = os.path.join(workdir, 'nssdb-policy'); os.makedirs(self.pdb, exist_ok=True)
            sh([os.path.join(path, 'certutil'), '-N', '-d', f'sql:{self.pdb}', '--empty-password'], env=self.env)
            with open(os.path.join(self.pdb, 'pkcs11.txt'), 'a') as f:
                f.write('\nlibrary=\nname=Policy\nNSS=flags=policyOnly,moduleDB\nconfig="allow=MLKEM1024"\n')
            self.trusted = set()

    def version(self):
        k, p = self.kind, self.path
        if k == 'node': return sh([p, '-p', '`node ${process.versions.node} (OpenSSL ${process.versions.openssl})`'])[1].strip()
        if k in ('deno', 'deno-node'): return sh([p, '--version'])[1].splitlines()[0].strip()
        if k == 'python': return sh([p, '-c', 'import sys,ssl;print("Python", sys.version.split()[0], "/", ssl.OPENSSL_VERSION)'])[1].strip()
        if k == 'java': return sh([os.path.join(p, 'bin', 'java'), '-version'])[1].splitlines()[1].strip()
        if k == 'nss':
            return 'NSS tstclnt (' + os.path.abspath(p) + ')'
        return ''

    def run(self, port, group, cafile, verify):
        k, p, mode = self.kind, self.path, 'verify' if verify else 'noverify'
        g = group or '-'
        if k == 'node':
            rc, out = sh([p, os.path.join(CLIENTS, 'node_client.mjs'), str(port), g, cafile, mode], timeout=20)
            return rc, out, 'tls.connect({ecdhCurve})' if group else 'default'
        if k == 'deno-node':
            rc, out = sh([p, 'run', '--quiet', '--allow-net', '--allow-read', '--allow-env',
                          os.path.join(CLIENTS, 'node_client.mjs'), str(port), g, cafile, mode], timeout=30)
            return rc, out, 'node:tls compat tls.connect({ecdhCurve})' if group else 'default'
        if k == 'deno':
            if not verify:
                return 1, 'Deno.connectTls has no per-connection verification switch (cert verification always on here)', 'default offer (no group option)'
            rc, out = sh([p, 'run', '--quiet', '--allow-net', '--allow-read', os.path.join(CLIENTS, 'deno_client.mjs'), str(port), cafile], timeout=30)
            return rc, out, 'default offer (Deno.connectTls has no group option)'
        if k == 'python':
            rc, out = sh([p, '-I', os.path.join(CLIENTS, 'py_client.py'), str(port), g, cafile, mode, 'api'], timeout=20)
            route = 'set_groups/set_ecdh_curve' if group else 'default'
            if group and 'CLIENT_CONFIG_ERROR' in out:
                cnf = os.path.join(self.d, f'py-{group}.cnf')
                open(cnf, 'w').write('openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\n'
                                     f'system_default = sd\n[sd]\nGroups = {group}\n')
                env = dict(os.environ, OPENSSL_CONF=cnf)
                rc2, out2 = sh([p, '-I', os.path.join(CLIENTS, 'py_client.py'), str(port), g, cafile, mode, 'conf'], timeout=20, env=env)
                return rc2, out + '\n--- retry via OPENSSL_CONF Groups= ---\n' + out2, f'OPENSSL_CONF system_default Groups={group} (API rejected the name)'
            return rc, out, route
        if k == 'java':
            rc, out = sh([os.path.join(p, 'bin', 'java'), os.path.join(CLIENTS, 'JavaClient.java'), str(port), g, cafile, mode], timeout=60)
            return rc, out, '-Djdk.tls.namedGroups' if group else 'default'
        if k == 'nss':
            def go(db):
                cmd = [os.path.join(p, 'tstclnt'), '-h', '127.0.0.1', '-p', str(port), '-V', 'tls1.3:tls1.3', '-d', f'sql:{db}']
                if group: cmd += ['-I', NSS_NAME[group]]
                if verify:
                    if (db, cafile) not in self.trusted:
                        sh([os.path.join(p, 'certutil'), '-A', '-d', f'sql:{db}', '-n', os.path.basename(cafile), '-t', 'CT,C,C', '-i', cafile], env=self.env)
                        self.trusted.add((db, cafile))
                else:
                    cmd += ['-o']
                return sh(cmd, inp='GET / HTTP/1.0\r\n\r\n', timeout=20, env=self.env)
            rc, out = go(self.db)
            route = f'tstclnt -I {NSS_NAME[group]}' if group else 'default'
            if group == 'MLKEM1024' and 'Shared groups' not in out:
                rc2, out2 = go(self.pdb)
                return rc2, out + '\n--- retry with NSS policy allow=MLKEM1024 ---\n' + out2, route + ' + NSS policy opt-in allow=MLKEM1024 (pure ML-KEM-1024 is off by default)'
            return rc, out, route
        raise SystemExit('unknown client kind ' + k)


def probe_group(cl, ossl, certs, group, certname):
    cafile = certs[certname][2]
    with Server(ossl, certs[certname], group) as s:
        rc, out, route = cl.run(s.port, group, cafile, True)
    offered, shared = parse_page(out)
    res = {'route': route, 'offered': offered or [], 'evidence': out.strip()[-500:]}
    if 'CLIENT_CONFIG_ERROR' in out and 'HANDSHAKE_OK' not in out:
        res['result'] = 'unavailable'; return res
    if shared and shared.split(':')[0].lower() == group.lower():
        # "opt-in-only": needs a library policy opt-in; "config-only": only reachable through OPENSSL_CONF, not the API
        res['result'] = 'opt-in-only' if 'opt-in' in route else 'config-only' if 'OPENSSL_CONF' in route else 'ok'
        res['group'] = group; return res
    # diagnose: does the key exchange work with certificate verification off?
    with Server(ossl, certs[certname], group) as s:
        rc2, out2, _ = cl.run(s.port, group, cafile, False)
    off2, shared2 = parse_page(out2)
    res['result'] = 'fail'
    if shared2 and shared2.split(':')[0].lower() == group.lower():
        res['kex_ok_without_cert_verification'] = True
        res['offered'] = off2 or res['offered']
        res['evidence_noverify'] = out2.strip()[-300:]
    elif offered is None and off2:
        res['offered'] = off2
    return res


def probe_default(cl, ossl, certs):
    with Server(ossl, certs['p384'], ALL_GROUPS) as s:
        rc, out, route = cl.run(s.port, None, certs['p384'][2], True)
    offered, shared = parse_page(out)
    if offered is None:
        return {'result': 'fail', 'offered': [], 'evidence': out.strip()[-400:]}
    cnsa = [g for g in offered if g.lower() in ('mlkem1024', 'secp384r1mlkem1024')]
    return {'result': 'ok' if cnsa else 'no-cnsa-kex', 'offered': offered, 'route': route, 'evidence': out.strip()[-300:]}


def nss_mldsa_cert(cl, ossl, d):
    """NSS certutil generates an ML-DSA-87 key + self-signed certificate; OpenSSL verifies it."""
    db = os.path.join(d, 'nss-mldsa'); os.makedirs(db, exist_ok=True)
    cu = os.path.join(cl.path, 'certutil'); noise = os.path.join(d, 'noise'); open(noise, 'wb').write(os.urandom(64))
    pem = os.path.join(d, 'nss-mldsa87.pem')
    sh([cu, '-N', '-d', f'sql:{db}', '--empty-password'], env=cl.env)
    rc, out = sh([cu, '-S', '-d', f'sql:{db}', '-n', 'mldsa87', '-s', 'CN=nss mldsa87', '-x', '-t', 'CT,,', '-k', 'mldsa',
                  '-q', 'ML-DSA-87', '-z', noise, '-2'], inp='y\n0\ny\n', env=cl.env)
    if rc:
        return {'result': 'unavailable', 'evidence': out.strip()[-300:]}
    rc, pemtxt = sh([cu, '-L', '-d', f'sql:{db}', '-n', 'mldsa87', '-a'], env=cl.env)
    open(pem, 'w').write(pemtxt)
    _, txt = sh([ossl, 'x509', '-in', pem, '-noout', '-text'])
    alg = re.search(r'Signature Algorithm: (\S+)', txt)
    rc, out = sh([ossl, 'verify', '-CAfile', pem, pem])
    return {'result': 'ok' if rc == 0 else 'fail', 'signature_algorithm': alg.group(1) if alg else None,
            'evidence': out.strip()[-200:]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--openssl', required=True)
    ap.add_argument('--client', action='append', required=True, help='KIND:TAG:PATH')
    ap.add_argument('--out-dir', default=os.path.join(os.path.dirname(HERE), 'results'))
    a = ap.parse_args()
    _, sver = sh([a.openssl, 'version'])
    os.makedirs(a.out_dir, exist_ok=True)
    with tempfile.TemporaryDirectory() as d:
        certs = make_certs(a.openssl, d)
        for spec in a.client:
            kind, tag, path = spec.split(':', 2)
            cl = Client(kind, path, d)
            R = {'tag': f'runtimes-{tag}', 'client': kind, 'client_version': cl.version(), 'server': sver.strip(), 'probes': {}}
            for g in GROUPS:
                for cn in ('mldsa87', 'p384'):
                    R['probes'][f'tls13.client.{g}.{cn}-cert'] = probe_group(cl, a.openssl, certs, g, cn)
            R['probes']['tls13.client.default-offer'] = probe_default(cl, a.openssl, certs)
            if kind == 'nss':
                R['probes']['x509.nss.mldsa87.certutil-then-openssl-verify'] = nss_mldsa_cert(cl, a.openssl, d)
            fn = os.path.join(a.out_dir, f'protocols-runtimes-{tag}.json')
            json.dump(R, open(fn, 'w'), indent=1)
            print(f'{tag}  ({R["client_version"]})')
            for k, v in R['probes'].items():
                extra = ' kex ok, cert verification failed' if v.get('kex_ok_without_cert_verification') else ''
                off = ' offered=' + ':'.join(v['offered']) if k.endswith('default-offer') else ''
                print(f'  {k:46s} {v["result"]}{extra}  [{v.get("route", "")}]{off}')


if __name__ == '__main__':
    main()
