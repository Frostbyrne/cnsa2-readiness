#!/usr/bin/env python3
"""Build docs/index.html (GitHub Pages) from results/*.json (public, positive-case runs) and
results/negative_reviewed.json (privately run negative cases, published only after review)."""
import json, glob, os, html, datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CNSA = [  # (column label, op, param, filter)
    ('ML-KEM-1024 keyGen', 'mlkem.keygen', 'ML-KEM-1024'),
    ('ML-KEM-1024 encap', 'mlkem.encap', 'ML-KEM-1024'),
    ('ML-KEM-1024 decap', 'mlkem.decap', 'ML-KEM-1024'),
    ('ML-KEM-1024 ek import', 'mlkem.ekcheck', 'ML-KEM-1024'),
    ('ML-DSA-87 keyGen', 'mldsa.keygen', 'ML-DSA-87'),
    ('ML-DSA-87 sign', 'mldsa.sign', 'ML-DSA-87'),
    ('ML-DSA-87 verify', 'mldsa.verify', 'ML-DSA-87'),
    ('LMS verify (SP 800-208)', 'lms.verify', None),
]
OTHER = [('ML-KEM-768', 'mlkem.keygen', 'ML-KEM-768'), ('ML-KEM-512', 'mlkem.keygen', 'ML-KEM-512'),
         ('ML-DSA-65', 'mldsa.keygen', 'ML-DSA-65'), ('ML-DSA-44', 'mldsa.keygen', 'ML-DSA-44')]


def cell(summary, op, param):
    agg = {}
    for k, v in summary.items():
        o, p, sign = k.split('|')
        if o != op or sign != 'pos' or (param and p != param):
            continue
        for kk, n in v.items():
            agg[kk] = agg.get(kk, 0) + n
    if not agg:
        return ('na', 'not run')
    tot = sum(agg.values()); ok = agg.get('pass', 0) + agg.get('pass-seedform', 0)
    bad = agg.get('fail', 0) + agg.get('error', 0); uns = agg.get('unsupported', 0)
    if bad:
        return ('bad', f'{bad} of {tot} fail')
    if ok == 0:
        return ('uns', 'not supported')
    txt = f'{ok}/{ok + uns} pass'
    if agg.get('pass-seedform'):
        txt += ' (seed-form keys only)'
    if uns:
        txt += f'; {uns} variants not exposed'
    return ('ok' if not uns else 'part', txt)


def main():
    res, protos = [], []
    for f in sorted(glob.glob(os.path.join(ROOT, 'results', '*.json'))):
        if f.endswith('.private.json') or f.endswith('negative_reviewed.json') or f.endswith('differential.json'):
            continue
        if os.path.basename(f).startswith(('firmware-', 'exposure')):
            continue
        if os.path.basename(f).startswith('protocols-'):
            protos.append(json.load(open(f))); continue
        res.append(json.load(open(f)))
    neg = {}
    p = os.path.join(ROOT, 'results', 'negative_reviewed.json')
    if os.path.exists(p):
        neg = json.load(open(p))
    rows = []
    for r in res:
        name = r['lib']; ver = r.get('meta', {}).get('version', '')
        tds = ''.join(f'<td class="{c}">{html.escape(t)}</td>' for c, t in (cell(r['summary'], op, pa) for _, op, pa in CNSA))
        oth = ', '.join(lab for lab, op, pa in OTHER if cell(r['summary'], op, pa)[0] in ('ok', 'part'))
        n = neg.get(name)
        ntxt = html.escape(n['text']) if n else 'not yet published'
        rows.append(f'<tr><th>{html.escape(name)}<br><small>{html.escape(ver)}</small></th>{tds}'
                    f'<td>{html.escape(oth) or "–"}</td><td class="neg">{ntxt}</td></tr>')
    head = ''.join(f'<th>{html.escape(l)}</th>' for l, _, _ in CNSA)
    acvp = res[0]['acvp']['acvp_server_commit'][:10] if res else '?'
    LBL = {'ok': 'yes', 'fail': 'no', 'unavailable': 'not available', 'no-cnsa-kex': 'no ML-KEM-1024 KEX', 'no-mldsa87': 'no ML-DSA-87 key type'}
    pkeys = sorted({k for p in protos for k in p['probes']})
    prow = []
    for p in protos:
        cells = []
        for k in pkeys:
            v = p['probes'].get(k)
            if not v: cells.append('<td class="na">–</td>'); continue
            r = v['result']; extra = ''
            if 'offered' in v: extra = '<br><small>' + html.escape(', '.join(v['offered']) or 'none') + '</small>'
            cells.append(f'<td class="{"ok" if r == "ok" else "bad" if r == "fail" else "uns"}">{html.escape(LBL.get(r, r))}{extra}</td>')
        prow.append(f'<tr><th>{html.escape(p["tag"])}</th>{"".join(cells)}</tr>')
    ptable = ('<h2>Protocols (real handshakes / operations)</h2><table><tr><th>stack</th>' + ''.join(f'<th>{html.escape(k)}</th>' for k in pkeys)
              + '</tr>' + ''.join(prow) + '</table><p><small>tls13.*: TLS 1.3 handshake with exactly that key-exchange group (MLKEM1024 = pure ML-KEM-1024; SecP384r1MLKEM1024 = hybrid) and an ML-DSA-87 server certificate (Go client: ECDSA P-384 server certificate, as Go has no ML-DSA). cms.*.default_digest: CMS signing with ML-DSA-87 without naming a digest. ssh.*: algorithms offered by the OpenSSH client.</small></p>') if protos else ''
    page = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CNSA 2.0 readiness and conformance lab</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1300px;margin:2em auto;padding:0 1em;line-height:1.45}}
table{{border-collapse:collapse;font-size:13px}}td,th{{border:1px solid #ccc;padding:4px 6px;vertical-align:top}}
td.ok{{background:#d9f2d9}}td.part{{background:#eef7d6}}td.uns{{background:#f3f3f3;color:#666}}td.bad{{background:#f6c6c6}}td.na{{color:#999}}
td.neg{{font-size:12px}}small{{color:#666}}</style></head><body>
<h1>CNSA 2.0 readiness and conformance lab</h1>
<div style="border:2px solid #b00;padding:.6em 1em;margin:1em 0;background:#fff6f6"><b>2 December 2026: NSA advises an immediate transition to post-quantum cryptography</b> for national security systems
(<a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/">NSA press release</a>, "Immediate Actions to Push Toward Post-Quantum").
As reported (<a href="https://cyberscoop.com/nsa-post-quantum-cryptography-advisory/">CyberScoop</a>, <a href="https://thequantuminsider.com/2026/12/02/nsa-faster-post-quantum-cryptography-migration/">The Quantum Insider</a>, <a href="https://www.executivegov.com/articles/nsa-post-quantum-cryptography-adoption-national-security-systems">ExecutiveGov</a>),
the advisory follows cryptographic findings disclosed by frontier AI developers. NSA and partner agencies say there is no immediate, widespread threat, but harvest-now-decrypt-later makes migration urgent.
It asks owners, operators and vendors to inventory cryptography (including firmware validation), plan transitions and <b>verify vendor readiness</b>. This page is a contribution to that last step: what open-source stacks actually support today, checked by running code.</div>
<p>Which open-source cryptography stacks implement the CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, LMS/XMSS),
<b>verified by running code</b> against the official NIST ACVP vectors (ACVP-Server commit <code>{acvp}</code>), not by reading
documentation. <b>These are test results, not certification</b>: nothing here says a product is compliant with CNSA 2.0 or
approved by anyone. What CNSA 2.0 requires, with quotes from NSA's documents: <a href="https://github.com/Frostbyrne/cnsa2-readiness/blob/master/docs/CNSA2.md">docs/CNSA2.md</a>
(new NSS acquisitions from <b>1 January 2027</b>).</p>
<h2>Key findings so far</h2><ul>
<li><b>Every stack tested passes every ACVP case its API exposes</b> for ML-KEM-1024 and ML-DSA-87; no positive or (privately run) negative case failed, apart from the .NET policy noted below.</li>
<li><b>Coverage, not correctness, is the gap.</b> Several stacks do not expose the operations ACVP needs: seed-only private keys (Go, BoringSSL, pyca), no ML-KEM-512 (Go, BoringSSL, pyca), no way to supply signing randomness (Go, BoringSSL, AWS-LC, .NET, pyca), and no HashML-DSA (OpenSSL, RustCrypto, BoringSSL, AWS-LC, pyca). wolfSSL 5.9.4 is the only stack here that exposed every tested operation.</li>
<li><b>LMS</b> (CNSA 2.0 firmware/software signing): wolfSSL verifies the official ACVP LMS SHA-256/192 vectors out of the box. OpenSSL 3.6+ contains LMS verification but <b>disables it by default</b>; built with <code>enable-lms</code> it verifies the same vectors (raw single-tree LMS encodings, matching CNSA 2.0, which disallows HSS). No other stack tested exposes LMS.</li>
<li><b>.NET 10</b> rejects 2 valid ACVP HashML-DSA-87 cases (SHA2-256 and SHA3-256 pre-hash) by design: it refuses pre-hashes weaker than the parameter set (FIPS 204 §5.4 guidance).</li>
<li><b>TLS 1.3</b>: OpenSSL 3.5/3.6/4.1 complete handshakes with pure ML-KEM-1024 and SecP384r1MLKEM1024 using ML-DSA-87 certificates; the Go crypto/tls client negotiates both groups.</li>
<li><b>CMS</b>: ML-DSA-87 signing without an explicit digest fails in OpenSSL 3.5.10 and 3.6.5 ("no default digest", openssl/openssl#28279) and works in 4.1.1; ML-KEM-1024 KEMRecipientInfo works from 3.6.</li>
<li><b>Runtimes and TLS stacks</b>: Node.js 24/26 negotiate pure ML-KEM-1024 and SecP384r1MLKEM1024 (with ML-DSA-87 certificates); NSS 3.135 offers SecP384r1MLKEM1024 by default but pure ML-KEM-1024 only with a policy opt-in; the JDK (25, 27) negotiates SecP384r1MLKEM1024 but not pure ML-KEM-1024 and offers no ML-DSA certificate signatures; Python's <code>ssl</code> module can select these groups only through OpenSSL configuration; Deno offers neither CNSA 2.0 group. Bouncy Castle 1.87 exposes the most ACVP operations among the JVM options, including LMS verification; JDK 27 verifies the LMS SHA-256/192 vectors, JDK 25 does not. Deno's WebCrypto <code>verify()</code> returns false for valid ML-DSA signatures that carry a context string (its <code>sign()</code> refuses non-empty contexts).</li>
<li><b>Firmware validation</b>: among open-source boot and signing stacks, only Mbed TLS / TF-PSA-Crypto (LMS verify; ML-DSA-87 experimental), TF-M's BL1_2 stage (LMS) and Linux kernel module signing (ML-DSA-87, since Linux 7.0) completed a real CNSA 2.0 sign+verify round trip in a release. No firmware verifier tested supports the <b>LMS SHA-256/192</b> sets NSA recommends, none supports XMSS, and U-Boot FIT, TF-A, vboot, shim/sbsigntools and the TPM2 stack (libtpms/swtpm/tpm2-tools) support no CNSA 2.0 signature at all; MCUboot has LMS only in an open pull request; cosign can verify but not create ML-DSA-87 signatures.</li>
<li><b>SSH</b>: OpenSSH 10.6p2 offers no ML-KEM-1024 key exchange (only ML-KEM-768 hybrids) and only an ML-DSA-44 hybrid key type, so it has no CNSA 2.0 post-quantum option yet.</li></ul>
<h2>Positive ACVP cases (valid inputs), CNSA 2.0 parameter sets</h2>
<table><tr><th>stack</th>{head}<th>other parameter sets exposed</th><th>negative cases (invalid ciphertexts, keys, signatures)</th></tr>
{''.join(rows)}</table>
{ptable}
{{DIFFERENTIAL}}
{{FIRMWARE}}
{{EXPOSURE}}
<p><small>"variants not exposed": e.g. HashML-DSA (pre-hash) or a deterministic-randomness interface the library does not offer;
these count against no one, they only bound what could be tested. Negative cases are run privately and published only after
review or coordinated disclosure (<a href="https://github.com/Frostbyrne/cnsa2-readiness/blob/master/DISCLOSURE.md">policy</a>).
Built {datetime.date.today().isoformat()} by GitHub Actions; source and drivers: <a href="https://github.com/Frostbyrne/cnsa2-readiness">github.com/Frostbyrne/cnsa2-readiness</a>.
Produced by an AI agent (Anthropic Claude) on behalf of the repository owner.</small></p>
</body></html>'''
    dtab = ''
    dp = os.path.join(ROOT, 'results', 'differential.json')
    if os.path.exists(dp):
        D = json.load(open(dp)); rows_d = []
        for k, v in D['stats'].items():
            op, prm = k.split('|')
            if op == 'mldsa.crossverify':
                acc = sum(n for kk, n in v.items() if kk.startswith('accept:')); rej = sum(n for kk, n in v.items() if kk.startswith('REJECT:'))
                libs = len([kk for kk in v if kk.startswith(('accept:', 'REJECT:'))])
                rows_d.append(f'<tr><td>{op}</td><td>{prm}</td><td>{libs} verifiers</td><td>{acc} accepted, {rej} rejected</td></tr>')
            else:
                dis = sum(n for kk, n in v.items() if kk.startswith('DISAGREE:'))
                rows_d.append(f'<tr><td>{op}</td><td>{prm}</td><td>{v.get("participants")} stacks</td><td>{v.get("cases")} cases, {dis} disagreements</td></tr>')
        dtab = (f'<h2>Interoperability: differential testing on fresh random inputs ({D["date"]})</h2><p>The same fresh random seeds, messages and randomness were fed to every stack that supports an operation, and outputs compared byte for byte; every stack\'s ML-DSA signatures were verified by every other stack. Stacks: '
                + html.escape(', '.join(f'{k} ({v})' for k, v in D['libs'].items())) + f'. <b>Disagreements: {D["disagreements"]}.</b></p><table><tr><th>operation</th><th>parameter set</th><th>participants</th><th>result</th></tr>' + ''.join(rows_d) + '</table>')
    page = page.replace('{DIFFERENTIAL}', dtab)
    frows = []
    for f in sorted(glob.glob(os.path.join(ROOT, 'results', 'firmware-*.json'))):
        F = json.load(open(f)); al = F.get('algorithms', {})
        def short(v):
            v = str(v); return html.escape(v if len(v) < 160 else v[:157] + '...')
        cls = lambda v: 'ok' if str(v).lower().startswith(('yes', 'verify')) else ('uns' if str(v).lower().startswith('no') else 'part')
        frows.append(f'<tr><th>{html.escape(F["stack"])}<br><small>{html.escape(F.get("version", ""))}</small></th>'
                     + ''.join(f'<td class="{cls(al.get(a, "no"))}">{short(al.get(a, "no"))}</td>' for a in ('LMS', 'XMSS', 'ML-DSA-87'))
                     + f'<td>{"yes" if F.get("roundtrip") else "no"}</td></tr>')
    ftab = ('<h2>Firmware / software signing (CNSA 2.0: LMS or XMSS single-tree, or ML-DSA-87)</h2><table><tr><th>stack</th><th>LMS</th><th>XMSS</th><th>ML-DSA-87</th><th>real sign+verify round trip</th></tr>'
            + ''.join(frows) + '</table><p><small>Checked by building and running where possible (scripts in <a href="https://github.com/Frostbyrne/cnsa2-readiness/tree/master/probes/firmware">probes/firmware/</a>); otherwise from the release source. No verifier accepted a tampered signature.</small></p>') if frows else ''
    page = page.replace('{FIRMWARE}', ftab)
    etab = ''
    ep = os.path.join(ROOT, 'results', 'exposure', 'exposure.json')
    if os.path.exists(ep):
        E = json.load(open(ep)); rws = []
        for eco, v in E['summary'].items():
            g = lambda k: v.get(k, {}).get('pct', '–') if isinstance(v.get(k), dict) else '–'
            fam = ', '.join(f'{f} {d["n"]}' for f, d in v.get('by_family_code_or_direct_dep', {}).items() if d.get('n'))
            rws.append(f'<tr><th>{html.escape(eco)}</th><td>{v.get("scanned_ok")}/{v.get("listed")}</td><td>{html.escape(v.get("evidence_level", ""))}</td>'
                       f'<td>{g("any_classical_pk_code_or_direct_dep")}%</td><td>{g("any_classical_pk_incl_protocols")}%</td><td>{g("key_cert_material")}%</td><td>{html.escape(fam) or "–"}</td></tr>')
        etab = ('<h2>Open-source post-quantum exposure map (top packages per ecosystem)</h2><p>Where quantum-vulnerable public-key cryptography (RSA, ECDSA/ECDH/EdDSA/X25519, DH, DSA) appears in the 100 most-depended-on packages of each ecosystem, using existing tools: PQCA sonar-cryptography (CBOMkit), cbomkit-theia, Go import analysis, and dependency-level evidence for npm and crates.io. Replacement path under CNSA 2.0: ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, LMS/XMSS for firmware signing. '
                '<b>Static analysis has false positives and negatives</b> (the source scanner found 7 of 12 known-positive control packages), usage is not a vulnerability, and shares are not comparable across ecosystems. Data: <a href="https://github.com/Frostbyrne/cnsa2-readiness/tree/master/results/exposure">results/exposure/</a> (JSON + CSV, per package).</p>'
                '<table><tr><th>ecosystem</th><th>scanned</th><th>evidence level</th><th>classical PK in code / direct dep</th><th>incl. protocol stacks (TLS, X.509, JOSE…)</th><th>ships key/cert files</th><th>families (direct)</th></tr>' + ''.join(rws) + '</table>')
    page = page.replace('{EXPOSURE}', etab)
    os.makedirs(os.path.join(ROOT, 'docs'), exist_ok=True)
    open(os.path.join(ROOT, 'docs', 'index.html'), 'w').write(page)
    print('site rows:', len(rows))


if __name__ == '__main__':
    main()
