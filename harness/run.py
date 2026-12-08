#!/usr/bin/env python3
"""Run one driver against the normalised ACVP vectors and compare its outputs (the harness, not the
driver, decides pass/fail).

  run.py --lib openssl --cmd "drivers/openssl/driver" [--public] [--ops mlkem.keygen,...] [--params ML-KEM-1024,...]

--public : run only POSITIVE cases (valid inputs) and never print per-case failure details.
           Negative cases (modified ciphertexts, malformed keys, invalid signatures) are
           security-sensitive: run them only privately (without --public); their results are
           published only after review / coordinated disclosure (see DISCLOSURE.md).
Writes results/<lib>[.private].json with per-(op, param) counts and, privately, failure details.
"""
import argparse, json, os, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPS = ['mlkem.keygen', 'mlkem.encap', 'mlkem.decap', 'mlkem.ekcheck', 'mlkem.dkcheck',
       'mldsa.keygen', 'mldsa.sign', 'mldsa.verify', 'lms.verify']


def is_negative(rec):
    e = rec['expect']
    if 'accepted' in e and not e['accepted']:
        return True
    if rec['op'] == 'mlkem.decap' and 'valid' not in rec.get('note', 'valid'):
        return True  # implicit-rejection cases (modified ciphertext)
    return False


def norm(v):
    return v.lower() if isinstance(v, str) else v


def compare(rec, out):
    """returns (verdict, detail) with verdict in pass/fail/unsupported/error/partial"""
    st = out.get('status')
    if st in ('unsupported', 'error'):
        return st, out.get('detail', '')
    if st != 'ok':
        return 'error', f'bad status {st!r}'
    e = rec['expect']
    if rec['op'] == 'mlkem.keygen' and 'dk' not in out and 'dk_seed' in out:
        ok = norm(out.get('ek')) == norm(e['ek']) and norm(out['dk_seed']) == norm(rec['d'] + rec['z'])
        return ('pass-seedform' if ok else 'fail'), ('' if ok else 'ek or seed mismatch')
    if rec['op'] == 'mldsa.keygen' and 'sk' not in out and 'sk_seed' in out:
        ok = norm(out.get('pk')) == norm(e['pk']) and norm(out['sk_seed']) == norm(rec['seed'])
        return ('pass-seedform' if ok else 'fail'), ('' if ok else 'pk or seed mismatch')
    for k, v in e.items():
        if k not in out:
            return 'error', f'missing output {k}'
        if norm(out[k]) != norm(v):
            return 'fail', f'{k} mismatch'
    return 'pass', ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--lib', required=True); ap.add_argument('--cmd', required=True)
    ap.add_argument('--public', action='store_true'); ap.add_argument('--ops', default=','.join(OPS))
    ap.add_argument('--params', default=''); ap.add_argument('--timeout', type=int, default=900)
    a = ap.parse_args()
    params = set(p for p in a.params.split(',') if p)
    cases = []
    for op in a.ops.split(','):
        p = os.path.join(ROOT, 'vectors', op + '.jsonl')
        if not os.path.exists(p): continue
        for line in open(p):
            r = json.loads(line)
            if params and r['param'] not in params: continue
            if a.public and is_negative(r): continue
            cases.append(r)
    feed = ''.join(json.dumps({k: v for k, v in r.items() if k not in ('expect', 'note')}) + '\n' for r in cases)
    t0 = time.time()
    try:
        proc = subprocess.run(a.cmd, shell=True, input=feed, capture_output=True, text=True, timeout=a.timeout)
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        stderr_tail = proc.stderr[-2000:]
    except subprocess.TimeoutExpired:
        lines, stderr_tail = [], 'TIMEOUT'
    outs, meta = {}, {}
    for l in lines:
        try:
            o = json.loads(l)
        except Exception:
            continue
        if o.get('id') == '__meta__': meta = o
        else: outs[o.get('id')] = o
    summary, failures = {}, []
    for r in cases:
        o = outs.get(r['id'], {'status': 'error', 'detail': 'no output (driver crashed?)'})
        verdict, detail = compare(r, o)
        key = f"{r['op']}|{r['param']}|{'neg' if is_negative(r) else 'pos'}"
        s = summary.setdefault(key, {})
        s[verdict] = s.get(verdict, 0) + 1
        if verdict in ('fail', 'error'):
            failures.append({'id': r['id'], 'op': r['op'], 'param': r['param'], 'negative': is_negative(r),
                             'verdict': verdict, 'detail': detail[:200], 'note': r.get('note', '')})
    res = {'lib': a.lib, 'meta': meta, 'public': a.public, 'seconds': round(time.time() - t0, 1),
           'acvp': json.load(open(os.path.join(ROOT, 'vectors', 'SOURCE.json'))), 'summary': summary}
    if not a.public:
        res['failures'] = failures; res['stderr_tail'] = stderr_tail
    os.makedirs(os.path.join(ROOT, 'results'), exist_ok=True)
    fn = os.path.join(ROOT, 'results', f"{a.lib}{'' if a.public else '.private'}.json")
    json.dump(res, open(fn, 'w'), indent=1, sort_keys=True)
    # console: counts only (never per-case details in public mode)
    print(f"{a.lib} {meta.get('version', '')}  ({res['seconds']} s)")
    for k in sorted(summary):
        if a.public and k.endswith('|neg'): continue
        print(f"  {k:40s} {summary[k]}")
    if not a.public and failures:
        print(f"  {len(failures)} failing/erroring cases -> {fn} (PRIVATE: do not publish negative-case failures)")


if __name__ == '__main__':
    main()
