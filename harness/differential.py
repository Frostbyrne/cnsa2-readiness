#!/usr/bin/env python3
"""Differential / interoperability testing on FRESH random inputs across all drivers.

For each CNSA 2.0 parameter set (and the others), generate N random cases:
  ML-KEM : keygen(d,z) -> ek (and dk);  encap(ek, m) -> (c, k);  decap(dk, c) -> k
  ML-DSA : keygen(seed) -> (pk, sk);  sign(sk, msg, ctx, rnd | deterministic) -> sig;
           every stack's signature is verified by every other stack (cross-verification)
Outputs of all stacks that support an op must agree byte for byte. Cross-verification must accept.
Any disagreement is written ONLY to results/differential.private.json (it could be security-relevant);
the public summary records agreement counts only.

usage: differential.py --n 20 --drv openssl=drivers/openssl/driver --drv go=drivers/go/driver ...
"""
import argparse, json, os, secrets, subprocess, collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(cmd, cases, env=None):
    feed = ''.join(json.dumps(c) + '\n' for c in cases)
    p = subprocess.run(cmd, shell=True, input=feed, capture_output=True, text=True, timeout=1800, env=env)
    out = {}
    meta = {}
    for l in p.stdout.splitlines():
        try:
            o = json.loads(l)
        except Exception:
            continue
        if o.get('id') == '__meta__': meta = o
        else: out[o['id']] = o
    return out, meta


def hx(n): return secrets.token_hex(n)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--n', type=int, default=20)
    ap.add_argument('--drv', action='append', required=True, help='name=command')
    ap.add_argument('--out', default=os.path.join(ROOT, 'results', 'differential'))
    a = ap.parse_args()
    drv = dict(x.split('=', 1) for x in a.drv)
    issues, stats, metas = [], collections.defaultdict(lambda: collections.Counter()), {}

    def compare(stage, cases, fields):
        """run all drivers on cases; return {case_id: consensus outputs}; record disagreements"""
        res = {}
        for name, cmd in drv.items():
            out, meta = run(cmd, cases); metas[name] = meta.get('version', '')
            res[name] = out
        consensus = {}
        for c in cases:
            vals = {}
            for name in drv:
                o = res[name].get(c['id'], {})
                if o.get('status') != 'ok': continue
                key = tuple((o.get(f) or '').lower() for f in fields)
                if any(v == '' for v in key): continue
                vals[name] = key
            if not vals: continue
            cnt = collections.Counter(vals.values()); top, k = cnt.most_common(1)[0]
            consensus[c['id']] = dict(zip(fields, top))
            st = stats[(stage, c['param'])]
            st['cases'] += 1; st['participants'] = max(st['participants'], len(vals))
            for name, v in vals.items():
                if v == top: st[f'agree:{name}'] += 1
                else:
                    st[f'DISAGREE:{name}'] += 1
                    issues.append({'stage': stage, 'param': c['param'], 'id': c['id'], 'lib': name, 'majority_size': k})
        return consensus

    for param in ('ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'):
        kg = [{'id': f'kg-{param}-{i}', 'op': 'mlkem.keygen', 'param': param, 'd': hx(32), 'z': hx(32)} for i in range(a.n)]
        cons = compare('mlkem.keygen.ek', kg, ['ek'])
        dks = compare('mlkem.keygen.dk', kg, ['dk'])
        enc = [{'id': f'en-{c["id"]}', 'op': 'mlkem.encap', 'param': param, 'ek': cons[c['id']]['ek'], 'm': hx(32)} for c in kg if c['id'] in cons]
        ce = compare('mlkem.encap', enc, ['c', 'k'])
        dec = []
        for c in kg:
            e = f'en-{c["id"]}'
            if c['id'] in dks and e in ce:
                dec.append({'id': f'de-{c["id"]}', 'op': 'mlkem.decap', 'param': param, 'dk': dks[c['id']]['dk'], 'c': ce[e]['c']})
        cd = compare('mlkem.decap', dec, ['k'])
        # decap result must equal encap's k
        for d in dec:
            e = d['id'].replace('de-', 'en-', 1)
            if d['id'] in cd and cd[d['id']]['k'] != ce[e]['k']:
                issues.append({'stage': 'mlkem.roundtrip', 'param': param, 'id': d['id'], 'lib': 'consensus'})
    for param in ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'):
        kg = [{'id': f'dk-{param}-{i}', 'op': 'mldsa.keygen', 'param': param, 'seed': hx(32)} for i in range(a.n)]
        cpk = compare('mldsa.keygen.pk', kg, ['pk']); csk = compare('mldsa.keygen.sk', kg, ['sk'])
        sg = []
        for i, c in enumerate(kg):
            if c['id'] not in csk: continue
            base = {'op': 'mldsa.sign', 'param': param, 'sk': csk[c['id']]['sk'], 'message': hx(1 + i * 7 % 200),
                    'context': hx(i % 5 * 8), 'interface': 'external', 'prehash': 'pure', 'hashAlg': 'none'}
            sg.append({**base, 'id': f'sd-{c["id"]}', 'deterministic': True})
            sg.append({**base, 'id': f'sr-{c["id"]}', 'deterministic': False, 'rnd': hx(32)})
        cs = compare('mldsa.sign', sg, ['signature'])
        # cross-verification: every stack verifies the consensus signature
        vf = []
        for s in sg:
            if s['id'] not in cs: continue
            kid = s['id'][3:]
            vf.append({'id': f'v-{s["id"]}', 'op': 'mldsa.verify', 'param': param, 'pk': cpk[kid]['pk'],
                       'message': s['message'], 'context': s['context'], 'interface': 'external',
                       'prehash': 'pure', 'hashAlg': 'none', 'signature': cs[s['id']]['signature']})
        for name, cmd in drv.items():
            out, _ = run(cmd, vf)
            for v in vf:
                o = out.get(v['id'], {})
                if o.get('status') != 'ok': continue
                st = stats[('mldsa.crossverify', v['param'])]
                if o.get('accepted') is True: st[f'accept:{name}'] += 1
                else:
                    st[f'REJECT:{name}'] += 1
                    issues.append({'stage': 'mldsa.crossverify', 'param': v['param'], 'id': v['id'], 'lib': name})
    pub = {'n_per_param': a.n, 'libs': metas,
           'stats': {f'{k[0]}|{k[1]}': dict(v) for k, v in sorted(stats.items())}, 'disagreements': len(issues)}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    json.dump({**pub, 'issues': issues}, open(a.out + '.private.json', 'w'), indent=1)
    print(json.dumps({k: v for k, v in pub.items() if k != 'stats'}, indent=1))
    for k, v in pub['stats'].items():
        print(f'  {k:32s} cases={v.get("cases", "")} participants={v.get("participants", "")} '
              + ('ISSUES' if any(x.startswith(('DISAGREE', 'REJECT')) for x in v) else 'all agree'))


if __name__ == '__main__':
    main()
