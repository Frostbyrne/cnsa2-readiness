"""TLS 1.3 probe client for Python's ssl module.
  python3 py_client.py PORT GROUP|- CAFILE verify|noverify api|conf
route "api": SSLContext.set_groups(GROUP) if present (Python 3.15+), else set_ecdh_curve(GROUP).
route "conf": no API call; GROUP must come from OPENSSL_CONF (the caller writes a Groups= system_default)."""
import socket, ssl, sys
port, group, cafile, mode, route = sys.argv[1:6]
print('OPENSSL', ssl.OPENSSL_VERSION, 'PYTHON', sys.version.split()[0])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
if mode == 'verify':
    ctx.load_verify_locations(cafile)
else:
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
if group != '-' and route == 'api':
    try:
        if hasattr(ctx, 'set_groups'):
            ctx.set_groups(group); print('ROUTE set_groups')
        else:
            ctx.set_ecdh_curve(group); print('ROUTE set_ecdh_curve')
    except Exception as e:
        print('CLIENT_CONFIG_ERROR', type(e).__name__, e); sys.exit(3)
try:
    with socket.create_connection(('127.0.0.1', int(port)), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname='127.0.0.1') as t:
            print('HANDSHAKE_OK', t.version(), getattr(t, 'group', lambda: None)())
            t.sendall(b'GET / HTTP/1.0\r\n\r\n')
            page = b''
            while True:
                d = t.recv(65536)
                if not d: break
                page += d
            print(page.decode(errors='replace'))
except Exception as e:
    print('TLS_ERROR', type(e).__name__, e); sys.exit(2)
