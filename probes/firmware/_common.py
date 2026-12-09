"""Shared helpers for probes/firmware/*.py (CNSA 2.0 firmware-signing inventory).

Every probe writes results/firmware-<stack>.json:
  {stack, version, algorithms: {LMS, XMSS, ML-DSA-87}, evidence: [...], roundtrip: bool}
Sources and builds go under .build/ (gitignored); builds use one CPU at nice 19.
Negative (tampered-signature) checks are written only to private/ (gitignored), see DISCLOSURE.md.
"""
import json, os, re, shutil, subprocess, tarfile, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD = os.path.join(ROOT, '.build')
SRC = os.path.join(BUILD, 'src')
BIN = os.path.join(BUILD, 'bin')
TOOLS = os.path.join(ROOT, 'probes', 'firmware', 'tools')
NICE = ['nice', '-n', '19']


def check_disk(min_gb=5):
    st = shutil.disk_usage(ROOT)
    if st.free < min_gb * 2**30:
        raise SystemExit(f'only {st.free / 2**30:.1f} GB free; need {min_gb} GB')


def fetch_tar(name, url, strip=1):
    """Download and unpack url into .build/src/<name> (once)."""
    dest = os.path.join(SRC, name)
    if os.path.isdir(dest) and os.listdir(dest):
        return dest
    os.makedirs(dest, exist_ok=True)
    tmp = dest + '.download'
    urllib.request.urlretrieve(url, tmp)
    with tarfile.open(tmp) as t:
        for m in t.getmembers():
            parts = m.name.split('/', strip)
            if len(parts) <= strip:
                continue
            m.name = parts[strip]
            t.extract(m, dest, filter='data')
    os.remove(tmp)
    return dest


def run(cmd, evidence=None, cwd=None, env=None, check=True, keep=40, input=None, label=None):
    """Run cmd (list or str), optionally append {cmd, rc, out} to evidence (output truncated to `keep` lines)."""
    shell = isinstance(cmd, str)
    p = subprocess.run(cmd, shell=shell, cwd=cwd, env=env, input=input, capture_output=True, text=True)
    out = (p.stdout + p.stderr).strip()
    if evidence is not None:
        lines = out.splitlines()
        evidence.append({'cmd': label or (cmd if shell else ' '.join(cmd)), 'rc': p.returncode,
                         'out': '\n'.join(lines[:keep]) + (f'\n... ({len(lines) - keep} more lines)' if len(lines) > keep else '')})
    if check and p.returncode != 0:
        raise RuntimeError(f'command failed ({p.returncode}): {cmd}\n{out[-3000:]}')
    return p


def grep(root, pattern, globs=('*.c', '*.h', '*.py', '*.go', '*.rs', 'Kconfig*', '*.txt', '*.cmake', '*.mk', '*.rst', '*.md'),
         exclude=(), maxn=25, flags='-rniE'):
    """grep -rniE pattern; returns list of 'path:line:text' relative to root."""
    cmd = ['grep', flags, pattern] + [f'--include={g}' for g in globs] + [f'--exclude-dir={e}' for e in exclude] + ['.']
    p = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    return [l[:300] for l in p.stdout.splitlines()][:maxn]


def write_result(stack, version, algorithms, evidence, roundtrip, notes=None, extra=None):
    rec = {'stack': stack, 'version': version, 'algorithms': algorithms, 'evidence': evidence,
           'roundtrip': bool(roundtrip)}
    if notes:
        rec['notes'] = notes
    if extra:
        rec.update(extra)
    os.makedirs(os.path.join(ROOT, 'results'), exist_ok=True)
    path = os.path.join(ROOT, 'results', f'firmware-{stack}.json')
    with open(path, 'w') as f:
        json.dump(rec, f, indent=1)
    print(json.dumps({k: rec[k] for k in ('stack', 'version', 'algorithms', 'roundtrip')}, indent=1))
    print('wrote', path)


def write_private(name, obj):
    d = os.path.join(ROOT, 'private')
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), 'w') as f:
        json.dump(obj, f, indent=1)


def flip(hexstr, pos=None):
    """Return hexstr with one byte flipped (default: a byte in the middle)."""
    b = bytearray(bytes.fromhex(hexstr))
    i = len(b) // 2 if pos is None else pos
    b[i] ^= 0x01
    return b.hex()
