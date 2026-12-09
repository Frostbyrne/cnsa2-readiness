// Conformance driver for the Web Cryptography API ML-KEM / ML-DSA algorithms (WICG "Modern Algorithms in the
// Web Cryptography API": importKey 'raw-seed' / 'raw-public' / 'pkcs8', getPublicKey, encapsulateBits /
// decapsulateBits, sign / verify with `context`). Runs under Deno (`deno run driver.mjs`) and Node
// (`node driver.mjs`, globalThis.crypto.subtle).
//
// Reads JSON Lines test cases on stdin, writes exactly one JSON line per case on stdout (PROTOCOL.md).
// It never compares against expected values; the harness does that. A WebCrypto NotSupportedError (the
// spec's error for an unsupported format/algorithm) is reported as "unsupported"; any other import error
// is a key rejection.
const isDeno = typeof Deno !== 'undefined';
const subtle = globalThis.crypto.subtle;
const KEM = { 'ML-KEM-512': '0609608648016503040401', 'ML-KEM-768': '0609608648016503040402', 'ML-KEM-1024': '0609608648016503040403' };
const DSA = { 'ML-DSA-44': 1, 'ML-DSA-65': 1, 'ML-DSA-87': 1 };
const CT = { 'ML-KEM-512': 768, 'ML-KEM-768': 1088, 'ML-KEM-1024': 1568 };

const fromHex = h => { const b = new Uint8Array(h.length / 2); for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(2 * i, 2), 16); return b; };
const toHex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('');
const hx = (c, k) => { if (typeof c[k] !== 'string') throw new Error(`missing field ${k}`); return fromHex(c[k]); };
const cat = (...a) => { const r = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let o = 0; for (const x of a) { r.set(x, o); o += x.length; } return r; };
const len = n => n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
const tlv = (t, b) => cat(Uint8Array.from([t, ...len(b.length)]), b);
const pkcs8Expanded = (oidHex, dk) => tlv(0x30, cat(fromHex('020100'), tlv(0x30, fromHex(oidHex)), tlv(0x04, tlv(0x04, dk))));
const unsup = (id, detail) => ({ id, status: 'unsupported', detail });
class Unsupported extends Error {}
const notSupported = e => e && (e.name === 'NotSupportedError');

// Capability probe (no test-vector data involved): does sign() accept a non-empty context? Deno 2.x throws
// NotSupportedError('Non-empty context is not supported') from sign() but its verify() silently returns false
// for a non-empty context, so verify-with-context is reported as unsupported when sign() refuses contexts.
let ctxProbe = null;
const CTX_UNSUP = 'non-empty ML-DSA context not supported (sign() throws NotSupportedError; verify() returns false for any non-empty context)';
async function contextSupported() {
  if (ctxProbe === null) {
    const k = await subtle.generateKey({ name: 'ML-DSA-44' }, false, ['sign', 'verify']);
    try { await subtle.sign({ name: 'ML-DSA-44', context: Uint8Array.of(1) }, k.privateKey, Uint8Array.of(2)); ctxProbe = true; }
    catch (e) { if (!notSupported(e)) throw e; ctxProbe = false; }
  }
  return ctxProbe;
}

async function importExpandedDk(param, dk, usages) {
  try { return await subtle.importKey('pkcs8', pkcs8Expanded(KEM[param], dk), { name: param }, false, usages); }
  catch (e) { if (notSupported(e)) throw new Unsupported('importKey(pkcs8) rejects the expandedKey form: ' + e.message); throw e; }
}

async function handle(c) {
  const { id, op, param } = c;
  if (op === 'lms.verify') return unsup(id, 'WebCrypto has no LMS/HSS');
  if (op.startsWith('mlkem.')) {
    if (!KEM[param]) return unsup(id, 'unknown param ' + param);
    const alg = { name: param };
    switch (op) {
      case 'mlkem.keygen': {
        const sk = await subtle.importKey('raw-seed', cat(hx(c, 'd'), hx(c, 'z')), alg, true, ['decapsulateBits']);
        const pk = await subtle.getPublicKey(sk, ['encapsulateBits']);
        return { id, status: 'ok', ek: toHex(await subtle.exportKey('raw-public', pk)), dk_seed: toHex(await subtle.exportKey('raw-seed', sk)) };
      }
      case 'mlkem.encap': return unsup(id, 'encapsulateBits() takes no encapsulation randomness m');
      case 'mlkem.decap': {
        const sk = await importExpandedDk(param, hx(c, 'dk'), ['decapsulateBits']);
        return { id, status: 'ok', k: toHex(await subtle.decapsulateBits(alg, sk, hx(c, 'c'))) };
      }
      case 'mlkem.ekcheck': {
        let accepted;
        try { await subtle.encapsulateBits(alg, await subtle.importKey('raw-public', hx(c, 'ek'), alg, false, ['encapsulateBits'])); accepted = true; }
        catch (e) { if (notSupported(e)) throw e; accepted = false; }
        return { id, status: 'ok', accepted };
      }
      case 'mlkem.dkcheck': {
        let accepted;
        try { const sk = await importExpandedDk(param, hx(c, 'dk'), ['decapsulateBits']); await subtle.decapsulateBits(alg, sk, new Uint8Array(CT[param])); accepted = true; }
        catch (e) { if (e instanceof Unsupported) throw e; accepted = false; }
        return { id, status: 'ok', accepted };
      }
    }
  }
  if (op.startsWith('mldsa.')) {
    if (!DSA[param]) return unsup(id, 'unknown param ' + param);
    switch (op) {
      case 'mldsa.keygen': {
        const sk = await subtle.importKey('raw-seed', hx(c, 'seed'), { name: param }, true, ['sign']);
        const pk = await subtle.getPublicKey(sk, ['verify']);
        return { id, status: 'ok', pk: toHex(await subtle.exportKey('raw-public', pk)), sk_seed: toHex(await subtle.exportKey('raw-seed', sk)) };
      }
      case 'mldsa.sign':
        return unsup(id, 'sign() is hedged with internal randomness only (no deterministic mode, no caller rnd); private keys import only from the seed');
      case 'mldsa.verify': {
        if (c.interface !== 'external') return unsup(id, 'no ML-DSA.Verify_internal / external-mu API');
        if (c.prehash === 'preHash') return unsup(id, 'no HashML-DSA API');
        const pk = await subtle.importKey('raw-public', hx(c, 'pk'), { name: param }, false, ['verify']);
        const p = { name: param };
        if (c.context) {
          if (!(await contextSupported())) return unsup(id, CTX_UNSUP);
          p.context = hx(c, 'context');
        }
        let accepted;
        try { accepted = await subtle.verify(p, pk, hx(c, 'signature'), hx(c, 'message')); }
        catch (e) { if (notSupported(e)) throw new Unsupported(e.message); accepted = false; }
        return { id, status: 'ok', accepted };
      }
    }
  }
  return unsup(id, 'unknown op ' + op);
}

async function readStdin() {
  if (isDeno) return await new Response(Deno.stdin.readable).text();
  let s = ''; process.stdin.setEncoding('utf8');
  for await (const d of process.stdin) s += d;
  return s;
}
function write(s) {
  if (isDeno) { const b = new TextEncoder().encode(s); let o = 0; while (o < b.length) o += Deno.stdout.writeSync(b.subarray(o)); }
  else process.stdout.write(s);
}

const version = isDeno ? `deno ${Deno.version.deno} (v8 ${Deno.version.v8})` : `node ${process.versions.node} WebCrypto (bundled OpenSSL ${process.versions.openssl})`;
write(JSON.stringify({ id: '__meta__', library: isDeno ? 'deno-webcrypto' : 'node-webcrypto', version }) + '\n');
const out = [];
for (const line of (await readStdin()).split('\n')) {
  if (!line.trim()) continue;
  let c;
  try { c = JSON.parse(line); } catch (e) { out.push(JSON.stringify({ id: null, status: 'error', detail: 'bad json' })); continue; }
  let r;
  try { r = await handle(c); }
  catch (e) { r = e instanceof Unsupported ? unsup(c.id, e.message) : { id: c.id, status: 'error', detail: String(e && (e.name + ': ' + e.message) || e).slice(0, 300) }; }
  out.push(JSON.stringify(r));
}
write(out.join('\n') + '\n');
