// TLS 1.3 probe client for Deno.connectTls (rustls). Deno.connectTls has no key-exchange-group option, so
// the client always offers its default groups.  deno run --allow-net --allow-read deno_client.mjs PORT CAFILE
const [port, cafile] = Deno.args;
let conn;
try {
  conn = await Deno.connectTls({ hostname: '127.0.0.1', port: Number(port), caCerts: [Deno.readTextFileSync(cafile)] });
  await conn.handshake();
  console.log('HANDSHAKE_OK');
  await conn.write(new TextEncoder().encode('GET / HTTP/1.0\r\n\r\n'));
  console.log(await new Response(conn.readable).text());
} catch (e) { console.log('TLS_ERROR ' + e.name + ': ' + e.message); Deno.exit(2); }
