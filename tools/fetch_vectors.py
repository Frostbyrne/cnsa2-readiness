#!/usr/bin/env python3
"""Fetch NIST ACVP vectors (usnistgov/ACVP-Server, pinned commit) and normalise them to
vectors/<op>.jsonl in the driver protocol (see PROTOCOL.md).

We use internalProjection.json, which contains inputs and expected outputs together.
usage: fetch_vectors.py [--commit SHA]
"""
import json, os, sys, urllib.request, argparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'vectors')
SETS = ['ML-KEM-keyGen-FIPS203', 'ML-KEM-encapDecap-FIPS203', 'ML-DSA-keyGen-FIPS204',
        'ML-DSA-sigGen-FIPS204', 'ML-DSA-sigVer-FIPS204', 'LMS-sigVer-SP800-208']


def fetch(commit, name):
    cache = os.path.join(OUT, 'acvp', commit, name + '.json')
    if not os.path.exists(cache):
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        url = f'https://raw.githubusercontent.com/usnistgov/ACVP-Server/{commit}/gen-val/json-files/{name}/internalProjection.json'
        with urllib.request.urlopen(url, timeout=120) as r:
            open(cache, 'wb').write(r.read())
    return json.load(open(cache))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--commit', default=None)
    a = ap.parse_args()
    commit = a.commit
    if not commit:
        with urllib.request.urlopen('https://api.github.com/repos/usnistgov/ACVP-Server/commits/master', timeout=60) as r:
            commit = json.load(r)['sha']
    out = {}
    def emit(op, rec):
        out.setdefault(op, []).append(rec)

    D = fetch(commit, 'ML-KEM-keyGen-FIPS203')
    for g in D['testGroups']:
        for t in g['tests']:
            emit('mlkem.keygen', {'id': f"mlkem-keygen-{t['tcId']}", 'op': 'mlkem.keygen', 'param': g['parameterSet'],
                                  'd': t['d'], 'z': t['z'], 'expect': {'ek': t['ek'], 'dk': t['dk']}})
    D = fetch(commit, 'ML-KEM-encapDecap-FIPS203')
    for g in D['testGroups']:
        fn = g['function']
        for t in g['tests']:
            base = {'param': g['parameterSet']}
            tid = f"mlkem-{fn}-{t['tcId']}"
            if fn == 'encapsulation':
                emit('mlkem.encap', {'id': tid, 'op': 'mlkem.encap', **base, 'ek': t['ek'], 'm': t['m'],
                                     'expect': {'c': t['c'], 'k': t['k']}})
            elif fn == 'decapsulation':
                emit('mlkem.decap', {'id': tid, 'op': 'mlkem.decap', **base, 'dk': t['dk'], 'c': t['c'],
                                     'expect': {'k': t['k']}, 'note': t.get('reason', '')})
            elif fn == 'encapsulationKeyCheck':
                emit('mlkem.ekcheck', {'id': tid, 'op': 'mlkem.ekcheck', **base, 'ek': t['ek'],
                                       'expect': {'accepted': bool(t['testPassed'])}, 'note': t.get('reason', '')})
            elif fn == 'decapsulationKeyCheck':
                emit('mlkem.dkcheck', {'id': tid, 'op': 'mlkem.dkcheck', **base, 'dk': t['dk'],
                                       'expect': {'accepted': bool(t['testPassed'])}, 'note': t.get('reason', '')})
    D = fetch(commit, 'ML-DSA-keyGen-FIPS204')
    for g in D['testGroups']:
        for t in g['tests']:
            emit('mldsa.keygen', {'id': f"mldsa-keygen-{t['tcId']}", 'op': 'mldsa.keygen', 'param': g['parameterSet'],
                                  'seed': t['seed'], 'expect': {'pk': t['pk'], 'sk': t['sk']}})
    for name, op in (('ML-DSA-sigGen-FIPS204', 'mldsa.sign'), ('ML-DSA-sigVer-FIPS204', 'mldsa.verify')):
        D = fetch(commit, name)
        for g in D['testGroups']:
            for t in g['tests']:
                rec = {'id': f"{op.replace('.', '-')}-{t['tcId']}", 'op': op, 'param': g['parameterSet'],
                       'interface': g['signatureInterface'], 'prehash': g['preHash'],
                       'hashAlg': t.get('hashAlg', 'none'), 'context': t.get('context', ''),
                       'externalMu': bool(g.get('externalMu', False))}
                if 'mu' in t: rec['mu'] = t['mu']
                else: rec['message'] = t['message']
                if op == 'mldsa.sign':
                    rec.update({'sk': t['sk'], 'deterministic': bool(g['deterministic'])})
                    if not g['deterministic']: rec['rnd'] = t['rnd']
                    rec['expect'] = {'signature': t['signature']}
                    if g.get('cornerCase', 'none') != 'none': rec['note'] = 'cornerCase=' + g['cornerCase']
                else:
                    rec.update({'pk': t['pk'], 'signature': t['signature'],
                                'expect': {'accepted': bool(t['testPassed'])}, 'note': t.get('reason', '')})
                emit(op, rec)
    D = fetch(commit, 'LMS-sigVer-SP800-208')
    for g in D['testGroups']:
        for t in g['tests']:
            emit('lms.verify', {'id': f"lms-verify-{t['tcId']}", 'op': 'lms.verify',
                                'param': f"{g.get('lmsMode')}/{g.get('lmOtsMode')}", 'pk': g.get('publicKey', t.get('publicKey')),
                                'message': t['message'], 'signature': t['signature'],
                                'expect': {'accepted': bool(t['testPassed'])}, 'note': t.get('reason', '')})
    os.makedirs(OUT, exist_ok=True)
    for op, recs in out.items():
        with open(os.path.join(OUT, op + '.jsonl'), 'w') as f:
            for r in recs: f.write(json.dumps(r) + '\n')
        print(f"{op:16s} {len(recs):5d} cases")
    json.dump({'acvp_server_commit': commit}, open(os.path.join(OUT, 'SOURCE.json'), 'w'))
    print('ACVP-Server commit', commit)


if __name__ == '__main__':
    main()
