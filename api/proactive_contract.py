"""Shared V8.1 surveillance validation, independent of FastAPI and ML runtime."""
import hashlib
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

THRESHOLD = 0.8223336775570512
SCHEMA = Path(__file__).resolve().parents[1] / 'docs/contracts/surveillance.schema.json'
VALIDATOR = Draft202012Validator(json.loads(SCHEMA.read_text(encoding='utf-8')), format_checker=FormatChecker())


def score_id(run_id, scenario, epoch):
    # Same algorithm as splunk/publish_v81.py. Reuse the original run ID.
    key = json.dumps([run_id, scenario, epoch, '8.1'], separators=(',', ':'))
    return 'v81-' + hashlib.sha256(key.encode()).hexdigest()


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def epoch(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    seconds = dt.timestamp()
    if not seconds.is_integer() or utc(int(seconds)) != value:
        raise ValueError('Expected canonical UTC seconds')
    return int(seconds)


def validate_surveillance(payload):
    VALIDATOR.validate(payload)
    t = epoch(payload['window_end'])
    if not 30 <= t <= 253402300799 or t % 30 or epoch(payload['window_start']) != t-30 or epoch(payload['decision_timestamp']) != t:
        raise ValueError('Invalid replay window or decision time')
    expected = score_id(payload['run_id'], payload['scenario'], t)
    if any(payload[k] != expected for k in ('score_id', 'event_id', 'correlation_id')):
        raise ValueError('Invalid correlation identifiers')
    if not math.isfinite(payload['score']) or payload['raw_priority'] != (payload['score'] > THRESHOLD):
        raise ValueError('Invalid score or raw decision')
    return payload
