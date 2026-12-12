"""Dedicated local Splunk bootstrap. Python stdlib only; no live attack or SOAR."""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlencode
import uuid
from xml.sax.saxutils import escape
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PROJECT = 'resilix-soc-team'
MGMT = 8089
HEC = 8088
TOKEN_NAME = 'resilix-local'
INDEXES = ('resilix_alerts', 'resilix_ai')
FIXTURE = ROOT / 'docs/evidence/sprint3/hec141-20261212-180244-eb631c82/scores.jsonl'

class SetupError(RuntimeError):
    pass


def merge_env(text, updates):
    """Keep unrelated settings/comments; remove duplicates of managed keys."""
    remaining = dict(updates)
    lines = []
    for line in text.lstrip('\ufeff').splitlines():
        match = re.match(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=', line)
        key = match.group(1) if match else None
        if key in updates:
            if key in remaining:
                lines.append(f'{key}={remaining.pop(key)}')
        else:
            lines.append(line)
    lines.extend(f'{key}={value}' for key, value in remaining.items())
    return '\n'.join(lines) + '\n'


def write_env(path, content):
    # Same-directory atomic replacement; no backup containing extra credentials.
    temp = path.with_name(path.name + '.tmp-' + uuid.uuid4().hex)
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            stream.write(content)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def run_docker(*args, capture=False, timeout=120):
    # Avoid shell interpolation and compose env precedence for local password.
    env = {k: v for k, v in os.environ.items() if k.upper() not in {'SPLUNK_PASSWORD','COMPOSE_PROJECT_NAME','COMPOSE_FILE'}}
    result = subprocess.run(['docker', *args], cwd=HERE, env=env,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None,
                            timeout=timeout, check=False)
    if result.returncode:
        raise SetupError(f'Docker command failed ({args[0]}, exit {result.returncode}). Check Docker Desktop / compose logs locally.')
    return result.stdout.decode('utf-8', errors='replace').strip() if capture else ''


def compose(*args, capture=False, timeout=120):
    return run_docker('compose', '--project-name', PROJECT, '--env-file', str(HERE / '.env'),
                      '-f', str(HERE / 'compose.yaml'), *args, capture=capture, timeout=timeout)


def port_in_use(port):
    with socket.socket() as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(('127.0.0.1', port)) == 0


def container_pin(container, port):
    # Trust the certificate from the explicitly selected local Docker container,
    # not the unauthenticated certificate obtained from the host port.
    pem = run_docker('exec', container, 'sh', '-c',
                     f'openssl s_client -connect 127.0.0.1:{port} </dev/null 2>/dev/null | openssl x509 -outform PEM',
                     capture=True, timeout=15)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def request(port, pin, path, auth=None, form=None, payload=None, timeout=20):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=timeout)
    try:
        conn.connect()
        actual = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if not hmac.compare_digest(actual, pin):
            raise SetupError('TLS certificate mismatch; no credentials sent. Stop and inspect the local container.')
        conn.auto_open = 0
        headers = {'Accept': 'application/json'}
        if auth:
            headers['Authorization'] = auth
        body = None
        if form is not None:
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
            body = urlencode(form, doseq=True).encode()
        elif payload is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(payload, allow_nan=False).encode()
        conn.request('POST' if body is not None else 'GET', path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeError):
            data = None
        return response.status, data
    finally:
        conn.close()


class Rest:
    def __init__(self, pin, password):
        self.pin = pin
        self.auth = 'Basic ' + base64.b64encode(('admin:' + password).encode()).decode()

    def call(self, path, form=None, missing=False):
        suffix = '&' if '?' in path else '?'
        status, data = request(MGMT, self.pin, path + suffix + 'output_mode=json', self.auth, form=form)
        if missing and status == 404:
            return None
        if status not in (200, 201) or not isinstance(data, dict):
            # Do not echo REST bodies: they may contain tokens.
            raise SetupError(f'Splunk REST {status}: {path.split("?")[0]}')
        return data


def studio_xml(path):
    data = json.loads(path.read_text(encoding='utf-8-sig'))
    definition = json.dumps(data, ensure_ascii=False, allow_nan=False).replace(']]>', ']]]]><![CDATA[>')
    return ('<dashboard version="2" theme="dark"><label>' + escape(data['title']) +
            '</label><description>' + escape(data.get('description', '')) +
            '</description><definition><![CDATA[' + definition + ']]></definition></dashboard>')


def configure(rest, update_dashboards):
    for name in INDEXES:
        path = '/services/data/indexes/' + name
        if rest.call(path, missing=True) is None:
            rest.call('/services/data/indexes', {'name': name})
        print('Index ready:', name, flush=True)
    global_path = '/servicesNS/nobody/system/data/inputs/http'
    rest.call(global_path, {'name': 'http', 'disabled': '0', 'enableSSL': '1', 'port': '8088'})
    token_path = '/servicesNS/nobody/splunk_httpinput/data/inputs/http'
    entries = rest.call(token_path + '?count=0').get('entry', [])
    entry = next((e for e in entries if e.get('name') in ('http://' + TOKEN_NAME, TOKEN_NAME)), None)
    if entry is None:
        rest.call(token_path, {'name': TOKEN_NAME, 'disabled': '0', 'index': 'resilix_alerts', 'indexes': 'resilix_alerts', 'sourcetype': 'resilix:alert'})
        entries = rest.call(token_path + '?count=0').get('entry', [])
        entry = next((e for e in entries if e.get('name') in ('http://' + TOKEN_NAME, TOKEN_NAME)), None)
    if not entry:
        raise SetupError('HEC token not found after creation.')
    content = entry.get('content', {})
    token = content.get('token', '')
    if not isinstance(token, str) or not re.fullmatch(r'[0-9a-fA-F-]{36}', token):
        raise SetupError('HEC token missing or masked. Check local Splunk HEC configuration.')
    if content.get('index') != 'resilix_alerts' or str(content.get('disabled')).lower() not in ('0', 'false'):
        raise SetupError('Existing HEC token has unexpected configuration; inspect it in Splunk Web.')
    dashboards = HERE / 'dashboards'
    views = '/servicesNS/admin/search/data/ui/views'
    for name, xml in [('soc_proactive_v81', (dashboards / 'soc_proactive_v81.xml').read_text(encoding='utf-8-sig')),
                      ('soc_overview_studio_v2', studio_xml(dashboards / 'soc_overview_studio_v2.json'))]:
        ET.fromstring(xml)
        exists = rest.call(views + '/' + name, missing=True) is not None
        if not exists:
            rest.call(views, {'name': name, 'eai:data': xml})
        elif update_dashboards:
            rest.call(views + '/' + name, {'eai:data': xml})
        print('Dashboard ready:', name, '(existing preserved)' if exists and not update_dashboards else '', flush=True)
    return token


def wait_for_pin(container, port, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            return container_pin(container, port)
        except (SetupError, ValueError, subprocess.TimeoutExpired):
            time.sleep(5)
    raise SetupError(f'Port {port} not ready. Check docker compose logs.')


def smoke(rest, settings):
    # Use the repository's previously computed diagnostic scores, not new inference.
    import publish_v81
    records = [json.loads(line) for line in FIXTURE.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    if len(records) != 20:
        raise SetupError('Expected exactly 20 committed diagnostic scores.')
    run = 'team-smoke-' + uuid.uuid4().hex
    os.environ.update(settings)
    envelopes = [publish_v81.make_envelope(r, run, test_only=True) for r in records]
    ids = {e['event']['score_id'] for e in envelopes}
    if len(ids) != 20:
        raise SetupError('Unexpected duplicate diagnostic score IDs.')
    print('Smoke run:', run, flush=True)
    # Single send; no automatic retry on ambiguous HEC delivery.
    try:
        publish_v81.send_envelopes(envelopes)
    except publish_v81.SplunkError:
        raise SetupError('HEC delivery not confirmed; inspect the printed run before rerunning.') from None
    query = ('search index=resilix_alerts sourcetype="resilix:v81:score" source="resilix:proactive_v81" '
             f'| spath | search run_id="{run}" '
             '| stats count as events dc(score_id) as unique_scores count(eval(_time=tonumber(window_end))) as matching_times')
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        # oneshot produces a single JSON results object (export is NDJSON).
        status, data = request(MGMT, rest.pin, '/services/search/jobs', rest.auth,
                               form={'search': query, 'exec_mode': 'oneshot', 'earliest_time': '0', 'latest_time': 'now', 'output_mode': 'json'}, timeout=60)
        if status != 200 or not isinstance(data, dict):
            raise SetupError(f'Smoke search failed (HTTP {status}); check run in Splunk Web.')
        rows = data.get('results', [])
        if rows:
            values = tuple(int(rows[0].get(k, 0)) for k in ('events','unique_scores','matching_times'))
            if values == (20, 20, 20):
                print('SMOKE PASS: 20 indexed, 20 unique IDs, 20 matching timestamps.', flush=True)
                return
            if values[0] > 20:
                raise SetupError('Unexpected duplicate smoke events.')
        time.sleep(5)
    raise SetupError('Smoke indexation not confirmed; inspect run before rerunning.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--accept-license', action='store_true')
    parser.add_argument('--update-dashboards', action='store_true')
    parser.add_argument('--skip-smoke', action='store_true')
    args = parser.parse_args()
    if not args.accept_license:
        parser.error('Read Splunk terms and explicitly pass --accept-license.')
    root_env = ROOT / '.env'
    text = (root_env if root_env.exists() else ROOT / '.env.example').read_text(encoding='utf-8-sig')
    # Only local dedicated deployment; never take over existing unmanaged Splunk.
    run_docker('info', capture=True)
    local = HERE / '.env'
    if not local.exists():
        if any(port_in_use(p) for p in (8000, HEC, MGMT)):
            raise SetupError('Port 8000/8088/8089 already in use. Existing services left untouched.')
        write_env(local, 'SPLUNK_PASSWORD=RlX9!' + secrets.token_hex(20) + '\n')
    match = re.fullmatch(r'SPLUNK_PASSWORD=([A-Za-z0-9!_-]{16,})\s*', local.read_text(encoding='utf-8-sig'))
    if not match:
        raise SetupError('Invalid local splunk/.env. Keep original generated password with its volumes.')
    password = match.group(1)
    print('Starting dedicated local Splunk...', flush=True)
    compose('up', '-d', timeout=1800)
    container = compose('ps', '-q', 'splunk', capture=True)
    if not re.fullmatch(r'[0-9a-f]{12,64}', container):
        raise SetupError('Cannot identify dedicated Compose container.')
    pin = wait_for_pin(container, MGMT, 600)
    rest = Rest(pin, password)
    deadline = time.monotonic() + 300
    while True:
        try:
            rest.call('/services/server/info')
            break
        except (SetupError, OSError, http.client.HTTPException) as exc:
            if isinstance(exc, SetupError) and ('TLS certificate mismatch' in str(exc) or 'REST 401' in str(exc) or 'REST 403' in str(exc)):
                raise
            if time.monotonic() >= deadline:
                raise SetupError('Management API not ready or password mismatch. Preserve volumes.') from None
            time.sleep(5)
    token = configure(rest, args.update_dashboards)
    hec_pin = wait_for_pin(container, HEC, 120)
    settings = {'SPLUNK_ENABLED': 'true', 'SPLUNK_HEC_URL': 'https://localhost:8088/services/collector/event',
                'SPLUNK_HEC_TOKEN': token, 'SPLUNK_HEC_CERT_SHA256': hec_pin, 'SPLUNK_CA_BUNDLE': '',
                'SPLUNK_INDEX': 'resilix_alerts', 'SPLUNK_SOURCETYPE': 'resilix:alert', 'SPLUNK_TIMEOUT_SECONDS': '10'}
    # Verify local HEC certificate from Docker against host listener even with --skip-smoke.
    status, data = request(HEC, hec_pin, '/services/collector/health')
    if status != 200 or not isinstance(data, dict) or data.get('code') != 17:
        raise SetupError(f'HEC health not confirmed (HTTP {status}).')
    if not args.skip_smoke:
        smoke(rest, settings)
    else:
        print('SMOKE SKIPPED: indexing not verified.', flush=True)
    updates = dict(settings)
    # 8000 belongs to Splunk. Preserve a custom non-conflicting API port.
    api_ports = re.findall(r'^\s*(?:export\s+)?API_PORT\s*=\s*[\'\"]?(\d+)', text, re.M)
    if not api_ports or api_ports[-1] == '8000':
        updates['API_PORT'] = '8010'
    write_env(root_env, merge_env(text, updates))
    print('SETUP COMPLETE. Splunk Web: http://localhost:8000 (admin; password in splunk/.env).', flush=True)
    print('Root .env updated. Restart FastAPI and use port 8010 (or your existing custom port).', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (SetupError, OSError, ValueError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        # Do not print potentially sensitive external error payloads.
        print('SETUP FAILED:', str(exc) if isinstance(exc, SetupError) else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
