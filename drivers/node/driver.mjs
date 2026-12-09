#!/usr/bin/env node
// Conformance driver for the Node.js `node:crypto` API (ML-KEM / ML-DSA, Node >= 24.7; backed by the
// OpenSSL bundled with Node). Reads JSON Lines test cases on stdin, writes exactly one JSON line per case
// on stdout (PROTOCOL.md). It never compares against expected values; the harness does that.
//
// API surface used: createPrivateKey({format:'raw-seed'}) (seed-based keygen), createPublicKey({format:
// 'raw-public'}), createPrivateKey(PKCS#8 DER, expandedKey CHOICE), crypto.encapsulate/decapsulate,
// crypto.sign/verify(null, data, {key, context}). Not exposed: caller-supplied encapsulation randomness m,
// deterministic or caller-rnd ML-DSA signing, ML-DSA internal / external-mu / HashML-DSA, LMS.
import crypto from 'node:crypto';

const KEM = { 'ML-KEM-512': ['ml-kem-512', '0609608648016503040401'], 'ML-KEM-768': ['ml-kem-768', '0609608648016503040402'],
              'ML-KEM-1024': ['ml-kem-1024', '0609608648016503040403'] };
const DSA = { 'ML-DSA-44': 'ml-dsa-44', 'ML-DSA-65': 'ml-dsa-65', 'ML-DSA-87': 'ml-dsa-87' };

const hx = (c, k) => { if (typeof c[k] !== 'string') throw new Error(`missing field ${k}`); return Buffer.from(c[k], 'hex'); };
const len = n => n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
const tlv = (t, b) => Buffer.concat([Buffer.from([t, ...len(b.length)]), b]);
/** OneAsymmetricKey with the ML-KEM-PrivateKey expandedKey CHOICE (draft-ietf-lamps-kyber-certificates) */
const pkcs8Expanded = (oidHex, dk) => tlv(0x30, Buffer.concat([Buffer.from('020100', 'hex'),
  tlv(0x30, Buffer.from(oidHex, 'hex')), tlv(0x04, tlv(0x04, dk))]));
const unsup = (id, detail) => ({ id, status: 'unsupported', detail });

function handle(c) {
  const { id, op, param } = c;
  if (op === 'lms.verify') return unsup(id, 'node:crypto has no LMS/HSS');
  if (op.startsWith('mlkem.')) {
    if (!KEM[param]) return unsup(id, 'unknown param ' + param);
    const [type, oid] = KEM[param];
    switch (op) {
      case 'mlkem.keygen': {
        const k = crypto.createPrivateKey({ key: Buffer.concat([hx(c, 'd'), hx(c, 'z')]), format: 'raw-seed', asymmetricKeyType: type });
        return { id, status: 'ok', ek: crypto.createPublicKey(k).export({ format: 'raw-public' }).toString('hex'),
                 dk_seed: k.export({ format: 'raw-seed' }).toString('hex') };
      }
      case 'mlkem.encap': return unsup(id, 'crypto.encapsulate() takes no encapsulation randomness m');
      case 'mlkem.decap': {
        const k = crypto.createPrivateKey({ key: pkcs8Expanded(oid, hx(c, 'dk')), format: 'der', type: 'pkcs8' });
        return { id, status: 'ok', k: crypto.decapsulate(k, hx(c, 'c')).toString('hex') };
      }
      case 'mlkem.ekcheck': {
        let accepted;
        try { crypto.encapsulate(crypto.createPublicKey({ key: hx(c, 'ek'), format: 'raw-public', asymmetricKeyType: type })); accepted = true; }
        catch (e) { accepted = false; }
        return { id, status: 'ok', accepted };
      }
      case 'mlkem.dkcheck': {
        let accepted;
        try {
          const k = crypto.createPrivateKey({ key: pkcs8Expanded(oid, hx(c, 'dk')), format: 'der', type: 'pkcs8' });
          crypto.decapsulate(k, Buffer.alloc({ 'ml-kem-512': 768, 'ml-kem-768': 1088, 'ml-kem-1024': 1568 }[type]));
          accepted = true;
        } catch (e) { accepted = false; }
        return { id, status: 'ok', accepted };
      }
    }
  }
  if (op.startsWith('mldsa.')) {
    const type = DSA[param];
    if (!type) return unsup(id, 'unknown param ' + param);
    switch (op) {
      case 'mldsa.keygen': {
        const k = crypto.createPrivateKey({ key: hx(c, 'seed'), format: 'raw-seed', asymmetricKeyType: type });
        return { id, status: 'ok', pk: crypto.createPublicKey(k).export({ format: 'raw-public' }).toString('hex'),
                 sk_seed: k.export({ format: 'raw-seed' }).toString('hex') };
      }
      case 'mldsa.sign':
        return unsup(id, 'crypto.sign() for ML-DSA is hedged with internal randomness only (no deterministic mode, no caller rnd), and private keys import only from the seed');
      case 'mldsa.verify': {
        if (c.interface !== 'external') return unsup(id, 'no ML-DSA.Verify_internal / external-mu API');
        if (c.prehash === 'preHash') return unsup(id, 'no HashML-DSA API');
        const pk = crypto.createPublicKey({ key: hx(c, 'pk'), format: 'raw-public', asymmetricKeyType: type });
        const opts = { key: pk };
        if (c.context) opts.context = hx(c, 'context');
        let accepted;
        try { accepted = crypto.verify(null, hx(c, 'message'), opts, hx(c, 'signature')); } catch (e) { accepted = false; }
        return { id, status: 'ok', accepted };
      }
    }
  }
  return unsup(id, 'unknown op ' + op);
}

let buf = '';
const out = [];
process.stdout.write(JSON.stringify({ id: '__meta__', library: 'node:crypto',
  version: `node ${process.versions.node} (bundled OpenSSL ${process.versions.openssl})` }) + '\n');
process.stdin.setEncoding('utf8');
process.stdin.on('data', d => { buf += d; });
process.stdin.on('end', () => {
  for (const line of buf.split('\n')) {
    if (!line.trim()) continue;
    let c;
    try { c = JSON.parse(line); } catch (e) { out.push(JSON.stringify({ id: null, status: 'error', detail: 'bad json' })); continue; }
    let r;
    try { r = handle(c); } catch (e) { r = { id: c.id, status: 'error', detail: String(e && e.message || e).slice(0, 300) }; }
    out.push(JSON.stringify(r));
  }
  process.stdout.write(out.join('\n') + '\n');
});
