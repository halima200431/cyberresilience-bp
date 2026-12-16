"""Forward new RESILIX BANK Docker JSON logs to local Splunk HEC.
Only lab observations; no inference, no incident dispatch, no replay or retry.
"""
from datetime import datetime, timezone
from getpass import getpass
import hashlib
import json
import math
import os
import subprocess
import queue
import threading
import signal
import time
from urllib.parse import urlsplit

from dotenv import load_dotenv
from demo_lab.scripts.manage import LAB, ROOT
from splunk.publish_v81 import send_envelopes, SplunkError
from demo_lab.scripts.collection_guard import single_writer, Receipts

FIELDS = {
    'http_access': {'kind','component','simulation','timestamp','timestamp_unix_s','request_id','method','path','status','duration_s','response_bytes','peer_ip','peer_port','server_port','protocol','upstream_duration_s'},
    'application': {'kind','component','simulation','timestamp','event','request_id','route','actor_ref','reason_code','entity_ref'},
}
COMPONENTS = {'http_access':'nginx','application':'resilix_bank'}


def envelope(line):
    try:
        row = json.loads(line)
        if not isinstance(row, dict): return None
        kind = row.get('kind')
        if kind not in FIELDS or row.get('component') != COMPONENTS[kind] or row.get('simulation') is not True:
            return None
        dt = datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
        if dt.tzinfo is None: return None
        epoch = row.get('timestamp_unix_s', dt.timestamp()) if kind == 'http_access' else dt.timestamp()
        if type(epoch) not in (float, int) or not math.isfinite(epoch) or abs(epoch-dt.timestamp())>2:
            return None
        clean = {k:v for k,v in row.items() if k in FIELDS[kind]}
        # All expected fields are scalar. Ignore unexpected nested payloads.
        if any(v is not None and type(v) not in (str,int,float,bool) for v in clean.values()): return None
        clean['observation_id'] = 'bank-' + hashlib.sha256(json.dumps(clean,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
        return dict(index='resilix_web',source='resilix:bank:'+kind,sourcetype='resilix:bank:'+kind,time=epoch,event=clean)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None


def main():
    runtime = LAB/'runtime'
    try:
        with single_writer(runtime/'forward_splunk.lock'), Receipts(runtime/'forward_splunk.sqlite3') as receipts:
            if receipts.unresolved():
                print('BLOCKED: unresolved HEC receipts. Verify indexation manually; no replay.', flush=True)
                return 1
            return run(receipts)
    except (RuntimeError, OSError) as exc:
        print('BLOCKED: collector or receipt store unavailable (' + type(exc).__name__ + ')', flush=True)
        return 1


def run(receipts):
    load_dotenv(ROOT/'.env', override=True)
    url = urlsplit(os.getenv('SPLUNK_HEC_URL',''))
    if url.scheme != 'https' or url.hostname not in ('localhost','127.0.0.1') or url.port != 8088 or url.path != '/services/collector/event':
        raise SystemExit('Expected local HTTPS HEC on port 8088 in root .env')
    if not (LAB/'.env').exists(): raise SystemExit('Start demo_lab first.')
    if not (os.getenv('SPLUNK_HEC_CERT_SHA256') or os.getenv('SPLUNK_CA_BUNDLE')):
        raise SystemExit('Configure existing local HEC certificate pin or trusted CA first.')
    token = getpass('Dedicated resilix_web HEC token: ').strip()
    if not token: raise SystemExit('No token supplied.')
    os.environ['SPLUNK_HEC_TOKEN'] = token
    command = ['docker','compose','--project-name','resilix-demo-lab','--env-file',str(LAB/'.env'),'-f',str(LAB/'docker-compose.yml'),'logs','--follow','--tail','0','--no-color','--no-log-prefix','nginx','webapp']
    # Never pass the HEC token or other root .env secrets to Docker.
    child_env = {k:v for k,v in os.environ.items() if not k.startswith(('SPLUNK_','API_TOKEN','N8N_','REVIEWER_'))}
    child = subprocess.Popen(command,cwd=LAB,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',env=child_env)
    print('Listening for NEW bank logs. Open the bank in your browser. Ctrl+C stops forwarding.',flush=True)
    BANK_BATCH_MAX = 50
    BANK_FLUSH_SECONDS = 1.0

    sent = 0
    batch = []
    deadline = None
    stop_requested = False

    messages = queue.Queue(maxsize=512)
    reader_done = threading.Event()
    reader_errors = []

    def request_stop(signum, frame):
        nonlocal stop_requested
        stop_requested = True

    def read_logs():
        try:
            for line in child.stdout:
                if stop_requested:
                    break

                while not stop_requested:
                    try:
                        messages.put(line, timeout=0.2)
                        break
                    except queue.Full:
                        continue
        except (OSError, ValueError) as exc:
            reader_errors.append(type(exc).__name__)
        finally:
            reader_done.set()

    def flush():
        nonlocal sent, deadline

        if not batch:
            return

        outgoing = []

        for item in batch:
            event_id = item['event']['observation_id']

            if receipts.begin(event_id):
                outgoing.append(item)

        batch.clear()
        deadline = None

        if not outgoing:
            return

        tick = time.perf_counter()

        # Keep uncertain deliveries pending. Never retry automatically.
        send_envelopes(outgoing)

        for item in outgoing:
            receipts.accepted(item['event']['observation_id'])

        sent += len(outgoing)

        elapsed = round(
            (time.perf_counter() - tick) * 1000, 2
        )

        print(
            f'HEC accepted batch={len(outgoing)} '
            f'total={sent} duration_ms={elapsed} '
            f'queue={messages.qsize()}',
            flush=True
        )

    def consume(line):
        nonlocal deadline

        item = envelope(line)

        if item is None:
            return

        if not batch:
            deadline = time.monotonic() + BANK_FLUSH_SECONDS

        batch.append(item)

        if len(batch) >= BANK_BATCH_MAX:
            flush()

    signals = [signal.SIGINT]

    if hasattr(signal, 'SIGBREAK'):
        signals.append(signal.SIGBREAK)

    previous_handlers = {}

    reader = threading.Thread(
        target=read_logs,
        daemon=True
    )

    try:
        for sig in signals:
            previous_handlers[sig] = signal.signal(
                sig, request_stop
            )

        reader.start()

        print(
            'BANK_BATCH_MODE: max=50 flush=1s',
            flush=True
        )

        while True:

            if stop_requested:
                reader.join(timeout=1)

                while True:
                    try:
                        consume(messages.get_nowait())
                    except queue.Empty:
                        break

                flush()

                print(
                    f'Graceful stop. HEC accepted={sent}',
                    flush=True
                )

                return 0

            if batch and time.monotonic() >= deadline:
                flush()

            if reader_done.is_set() and messages.empty():
                flush()

                print(
                    f'Docker stream ended. accepted={sent}; '
                    f'reader_errors={reader_errors}',
                    flush=True
                )

                return 1

            try:
                line = messages.get(timeout=0.2)
            except queue.Empty:
                continue

            consume(line)

    except SplunkError:
        print(
            'BLOCKED: HEC delivery uncertain. '
            'Verify pending receipts manually. No retry.',
            flush=True
        )

        return 1

    finally:
        stop_requested = True

        if child.poll() is None:
            child.terminate()

            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()

        if reader.is_alive():
            reader.join(timeout=2)

        if child.stdout and not reader.is_alive():
            child.stdout.close()

        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)

if __name__ == '__main__': raise SystemExit(main())
