// TLS 1.3 probe client for node:tls (also runs under Deno's node:tls compatibility layer).
//   node node_client.mjs PORT GROUP|- CAFILE verify|noverify
// Connects to 127.0.0.1:PORT, offers only GROUP via ecdhCurve (or the runtime default when "-"), sends an
// HTTP/1.0 GET to `openssl s_server -www` and prints the status page (which lists the client's offered groups).
import tls from 'node:tls';
import fs from 'node:fs';
const [port, group, cafile, mode] = process.argv.slice(2);
const opts = { host: '127.0.0.1', port: Number(port), minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
               ca: fs.readFileSync(cafile), rejectUnauthorized: mode === 'verify' };
if (group !== '-') opts.ecdhCurve = group;
let sock;
try { sock = tls.connect(opts); } catch (e) { console.log('CLIENT_CONFIG_ERROR ' + e.message); process.exit(3); }
let page = '';
const timer = setTimeout(() => { console.log('TIMEOUT'); process.exit(4); }, 10000);
sock.on('secureConnect', () => {
  console.log('HANDSHAKE_OK protocol=' + sock.getProtocol() + ' authorized=' + sock.authorized +
              (sock.authorizationError ? ' authError=' + sock.authorizationError : ''));
  try { console.log('EPHEMERAL ' + JSON.stringify(sock.getEphemeralKeyInfo())); } catch (e) {}
  sock.write('GET / HTTP/1.0\r\n\r\n');
});
sock.on('data', d => { page += d; });
sock.on('error', e => { console.log('TLS_ERROR ' + (e.code || '') + ' ' + e.message); clearTimeout(timer); process.exit(2); });
sock.on('end', () => { console.log(page); clearTimeout(timer); process.exit(0); });
sock.on('close', () => { console.log(page); clearTimeout(timer); process.exit(0); });
