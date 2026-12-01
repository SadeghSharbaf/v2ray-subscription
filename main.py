"""Fetch one public subscription and publish only verified proxy connections."""
import base64
import collections
import concurrent.futures
import ipaddress
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time
import urllib.parse as u
import urllib.request
import uuid
from datetime import datetime, timezone

SOURCE = 'https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt'
MAX_CONFIGS = 200
WORKERS = 12
TIMEOUT = 8
TEST_URL = 'https://www.gstatic.com/generate_204'
ROOT = pathlib.Path(__file__).resolve().parent


def b64decode(s):
    s = u.unquote(s).strip()
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4)).decode('utf-8')


def parse_lines(text):
    text = text.lstrip('\ufeff').strip()
    if '://' not in text:
        text = b64decode(text)
    return list(dict.fromkeys(x.strip() for x in text.splitlines()
                              if x.strip() and not x.lstrip().startswith('#') and '://' in x))


def tls(host, q, security='tls'):
    if security in ('none', ''):
        return None
    if security not in ('tls', 'reality'):
        raise ValueError('unsupported security')
    t = {'enabled': True, 'server_name': q.get('sni') or q.get('peer') or host}
    # Never disable TLS verification in the probe.
    if q.get('alpn'):
        t['alpn'] = q['alpn'].split(',')
    fp = q.get('fp')
    if fp or security == 'reality':
        t['utls'] = {'enabled': True, 'fingerprint': fp or 'chrome'}
    if security == 'reality':
        t['reality'] = {'enabled': True, 'public_key': q['pbk'], 'short_id': q.get('sid', '')}
    return t


def transport(q):
    typ = q.get('type', 'tcp') or 'tcp'
    if typ in ('tcp', 'raw'):
        if q.get('headerType', 'none') not in ('none', ''):
            raise ValueError('unsupported TCP header')
        return None
    if typ in ('ws', 'httpupgrade'):
        t = {'type': typ, 'path': q.get('path') or '/'}
        if q.get('host'):
            if typ == 'ws':
                t['headers'] = {'Host': q['host']}
            else:
                t['host'] = q['host']
        return t
    if typ == 'grpc':
        return {'type': 'grpc', 'service_name': q.get('serviceName') or q.get('path') or ''}
    if typ in ('http', 'h2'):
        return {'type': 'http', 'host': q.get('host', '').split(',') if q.get('host') else [], 'path': q.get('path') or '/'}
    raise ValueError('unsupported transport')


def parse_uri(uri):
    scheme = uri.split('://', 1)[0].lower()
    if scheme == 'vmess':
        d = json.loads(b64decode(uri.split('://', 1)[1].split('#', 1)[0]))
        host, port = str(d['add']), int(d['port'])
        o = {'type': 'vmess', 'uuid': str(uuid.UUID(d['id'])), 'security': d.get('scy') or 'auto', 'alter_id': int(d.get('aid') or 0)}
        q = {'type': d.get('net', 'tcp'), 'headerType': d.get('type', 'none'), 'host': d.get('host', ''), 'path': d.get('path', ''), 'sni': d.get('sni', ''), 'alpn': d.get('alpn', ''), 'fp': d.get('fp', '')}
        t = tls(host, q, d.get('tls') or 'none')
        tr = transport(q)
        if t: o['tls'] = t
        if tr: o['transport'] = tr
    elif scheme == 'ss':
        body = uri.split('://', 1)[1].split('#', 1)[0]
        authority, _, query = body.partition('?')
        q = dict(u.parse_qsl(query))
        if q.get('plugin') or q.get('type', 'tcp') not in ('tcp', '', 'none') or q.get('headerType', 'none') not in ('none', ''):
            raise ValueError('unsupported SS plugin/transport')
        if '@' not in authority:
            authority = b64decode(authority.rstrip('/'))
        userinfo, addr = authority.rsplit('@', 1)
        if ':' not in userinfo:
            userinfo = b64decode(userinfo)
        else:
            userinfo = u.unquote(userinfo)
        method, password = userinfo.split(':', 1)
        a = u.urlsplit('ss://' + addr.rstrip('/'))
        host, port = a.hostname, a.port
        if not method or not password: raise ValueError('missing credentials')
        o = {'type': 'shadowsocks', 'method': method, 'password': password}
    elif scheme in ('vless', 'trojan', 'hy2', 'hysteria2'):
        a = u.urlsplit(uri)
        host, port = a.hostname, a.port
        q = dict(u.parse_qsl(a.query))
        user = u.unquote(a.username or '')
        if not user: raise ValueError('missing credentials')
        if scheme == 'vless':
            if q.get('encryption', 'none') != 'none': raise ValueError('unsupported encryption')
            o = {'type': 'vless', 'uuid': str(uuid.UUID(user))}
            if q.get('flow'): o['flow'] = q['flow']
            t = tls(host, q, q.get('security', 'none'))
            tr = transport(q)
        elif scheme == 'trojan':
            o = {'type': 'trojan', 'password': user}
            t = tls(host, q, q.get('security', 'tls'))
            tr = transport(q)
        else:
            o = {'type': 'hysteria2', 'password': user + (':' + u.unquote(a.password) if a.password else '')}
            t, tr = tls(host, q), None
            if q.get('obfs'):
                if q['obfs'] != 'salamander': raise ValueError('unsupported obfs')
                o['obfs'] = {'type': 'salamander', 'password': q['obfs-password']}
        if t: o['tls'] = t
        if tr: o['transport'] = tr
    else:
        raise ValueError('unsupported protocol')
    if not host or not port or not 1 <= int(port) <= 65535:
        raise ValueError('invalid endpoint')
    o.update(server=host, server_port=int(port), tag='candidate')
    return o


def public_ip(host, port):
    # Resolve first and use the exact checked public IP; no private/loopback targets.
    addresses = {a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    if not addresses or any(not ipaddress.ip_address(a).is_global or ipaddress.ip_address(a).is_multicast for a in addresses):
        raise ValueError('non-public endpoint')
    return sorted(addresses, key=lambda a: (':' in a, a))[0]


def probe(item):
    uri, outbound, local_port = item
    proc = None
    try:
        outbound = dict(outbound)
        outbound['server'] = public_ip(outbound['server'], outbound['server_port'])
        config = {'log': {'disabled': True}, 'inbounds': [{'type': 'mixed', 'tag': 'probe', 'listen': '127.0.0.1', 'listen_port': local_port}], 'outbounds': [outbound], 'route': {'final': 'candidate'}}
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / 'config.json'
            p.write_text(json.dumps(config), encoding='utf-8')
            proc = subprocess.Popen(['sing-box', 'run', '-c', str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if proc.poll() is not None: return None
                try:
                    with socket.create_connection(('127.0.0.1', local_port), timeout=.15): pass
                    break
                except OSError: time.sleep(.05)
            else: return None
            # No redirects, no secrets, TLS verification enabled, no fallback/direct connection.
            result = subprocess.run(['curl', '--silent', '--show-error', '--proxy', f'socks5h://127.0.0.1:{local_port}', '--noproxy', '', '--connect-timeout', str(TIMEOUT), '--max-time', str(TIMEOUT), '--output', os.devnull, '--write-out', '%{http_code} %{time_total}', TEST_URL], capture_output=True, text=True, timeout=TIMEOUT+2)
            if result.returncode == 0:
                code, duration = result.stdout.split()
                if code == '204': return (round(float(duration)*1000), uri)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()
    return None


def main():
    import shutil
    if not shutil.which('sing-box') or not shutil.which('curl'):
        raise SystemExit('sing-box and curl are required')
    req = urllib.request.Request(SOURCE, headers={'User-Agent': 'v2ray-subscription/1.0'})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(5_000_001)
    if len(data) > 5_000_000: raise SystemExit('Source too large')
    lines = parse_lines(data.decode('utf-8-sig'))
    candidates, skipped, seen = [], collections.Counter(), set()
    for uri in lines:
        try:
            o = parse_uri(uri)
            key = json.dumps(o, sort_keys=True)
            if key in seen:
                skipped['equivalent_duplicate'] += 1
                continue
            seen.add(key)
            candidates.append((uri, o, 20000 + len(candidates)))
        except (ValueError, KeyError, TypeError, UnicodeError, OverflowError):
            skipped['unsupported_or_invalid'] += 1
    if not candidates or len(candidates) > 5000:
        raise SystemExit('No supported candidates or unexpected source size; previous output retained')
    print(f'Unique source lines: {len(lines)}; candidates: {len(candidates)}; skipped: {dict(skipped)}', flush=True)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(probe, x) for x in candidates]
        for i, future in enumerate(concurrent.futures.as_completed(futures), 1):
            result = future.result()
            if result is not None: results.append(result)
            if i % 50 == 0 or i == len(futures):
                print(f'Tested {i}/{len(futures)}; passed {len(results)}', flush=True)
    if not results:
        raise SystemExit('No proxy passed; previous published files retained')
    selected = sorted(results)[:MAX_CONFIGS]
    content = '\n'.join(uri for _, uri in selected) + '\n'
    output = ROOT / 'output'
    output.mkdir(exist_ok=True)
    (output / 'subscription.txt').write_text(content, encoding='utf-8')
    (output / 'subscription_base64.txt').write_text(base64.b64encode(content.encode()).decode()+'\n', encoding='ascii')
    status = {'updated_at_utc': datetime.now(timezone.utc).isoformat(), 'source': SOURCE, 'source_unique': len(lines), 'tested': len(candidates), 'skipped': dict(skipped), 'passed': len(results), 'published': len(selected), 'fastest_ms': selected[0][0], 'slowest_published_ms': selected[-1][0], 'test': 'HTTPS 204 through actual proxy from GitHub runner; not ICMP or local ISP latency'}
    (output / 'status.json').write_text(json.dumps(status, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(status), flush=True)


if __name__ == '__main__':
    main()
