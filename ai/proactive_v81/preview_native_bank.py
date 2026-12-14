"""Experimental, read-only V8.1 scores on partial local-bank observations.
Never a live-scoring readiness decision. No alert, HEC, API or SOAR output.
"""
import argparse
import csv
import datetime as dt
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from audit_native_bank import audit
from inference_v81 import InferenceV81, MODEL_SHA256, validate_window
import proactive as p

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / 'demo_lab/sensors/runtime'
SCOPE = 'BANK_PARTIAL_EXPERIMENT_ONLY'
COVERAGE = 'UNVERIFIED_PARTIAL'


def utc(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat()


def calculate(audit_dir, engine, now, lookback=900):
    """Score observed rows only, with the audit's conditional zero counts.
    Missing time slots are not synthesized; each snapshot starts a new history.
    """
    audit_dir = Path(audit_dir)
    report = json.loads((audit_dir / 'report.json').read_text(encoding='utf-8'))
    if report.get('status') != 'NOT_READY_FOR_LIVE_SCORING' or report.get('coverage') != COVERAGE:
        raise ValueError('Expected a native partial audit, not validated live input')
    if not 60 <= lookback <= 3600:
        raise ValueError('lookback must be 60–3600 seconds')
    # Retain 300 s of preceding observed history and exclude the latest 60 s
    # to reduce in-flight writes. This is not a completeness watermark.
    cutoff = int(now - 60) // 30 * 30
    start = cutoff - lookback
    rows = []
    previous = None
    with (audit_dir / 'partial_windows.csv').open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        expected = ['start', 'end', 'coverage', *p.FEATURES]
        if reader.fieldnames != expected:
            raise ValueError('Unexpected native audit schema')
        for r in reader:
            if None in r or any(v is None for v in r.values()) or r['coverage'] != COVERAGE:
                raise ValueError('Invalid partial row')
            row = validate_window(dict(scenario='bank-partial-preview', start=int(r['start']), end=int(r['end']),
                                       **{k: float(r[k]) for k in p.FEATURES}))
            if previous is not None and row['start'] <= previous:
                raise ValueError('Duplicate or unordered audit rows')
            previous = row['start']
            if start - 300 <= row['start'] and row['end'] <= cutoff:
                rows.append(row)
    if len(rows) > 150:
        raise ValueError('Unexpected window count')
    result = []
    for row in rows:
        e = engine.score_window(row)['event']
        value = float(e['score'])
        if not math.isfinite(value) or not 0 <= value <= 1:
            raise ValueError('Invalid model score')
        if row['start'] >= start:
            # Intentionally discard ALL decision/priority and transport fields.
            result.append({'start_utc': utc(row['start']), 'end_utc': utc(row['end']),
                           'conditional_score': value, **{k: row[k] for k in p.FEATURES}})
    return {'scope': SCOPE, 'coverage': COVERAGE, 'live_scoring_ready': False,
            'model_sha256': MODEL_SHA256, 'generated_utc': utc(now),
            'status': 'PARTIAL_PREVIEW' if result else 'NO_RECENT_OBSERVATIONS',
            'lookback_seconds': lookback, 'cutoff_utc': utc(cutoff),
            'counts_audit_total': report['counts'], 'issues_audit_total': report['issues'],
            'window_count': len(result), 'windows': result,
            'limitations': ['Partial coverage: zero counts may mean missing telemetry.',
                'Technical IDS alerts retained; possible checksum artifacts and domain shift.',
                'AMiner training events excluded by the native audit; readiness unverified.',
                'No missing slots filled; no operational decisions or validated probabilities.',
                'Delayed observations can revise a subsequent snapshot.']}


def save_snapshot(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    name = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         delete=False, suffix='.tmp') as f:
            name = f.name
            json.dump(payload, f, ensure_ascii=False, allow_nan=False, indent=2)
            f.write('\n')
        os.replace(name, path)
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


def fresh_audit(runtime):
    exports = runtime / 'exports'
    before = set(exports.iterdir()) if exports.exists() else set()
    proc = subprocess.run([sys.executable, str(ROOT/'demo_lab/sensors/setup.py'), 'export'],
                          cwd=ROOT, check=True, timeout=60, capture_output=True, text=True,
                          encoding='utf-8', errors='replace')
    after = {x for x in exports.iterdir() if x.is_dir()} - before
    if len(after) != 1:
        raise ValueError('Expected exactly one new sensor export; avoid concurrent exports')
    exp = after.pop()
    if not all((exp / name).is_file() for name in ('wazuh_native.jsonl','aminer_native.log')):
        raise ValueError('Native export incomplete')
    out = runtime / ('audit-preview-' + exp.name)
    audit(runtime, exp, out)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--allow-partial-preview', action='store_true', required=True,
                    help='Explicit consent to conditional research scores, not operational detection')
    ap.add_argument('--audit', type=Path, help='Use an existing native audit once, without Docker export')
    ap.add_argument('--iterations', type=int, default=1)
    ap.add_argument('--interval', type=int, default=60)
    args = ap.parse_args()
    if not 1 <= args.iterations <= 30 or args.interval < 30 or (args.audit and args.iterations != 1):
        ap.error('Use 1–30 iterations, interval >=30 seconds; existing audit is one-shot only')
    path = RUNTIME / 'preview/latest.json'
    for i in range(args.iterations):
        try:
            directory = args.audit or fresh_audit(RUNTIME)
            result = calculate(directory, InferenceV81(), time.time())
            save_snapshot(path, result)
            print(json.dumps({k:v for k,v in result.items() if k != 'windows'}, ensure_ascii=False), flush=True)
        except Exception as exc:
            save_snapshot(path, {'scope': SCOPE, 'coverage': COVERAGE, 'live_scoring_ready': False,
                'status':'BLOCKED', 'generated_utc':utc(time.time()), 'window_count':0, 'windows':[]})
            print(f'BLOCKED: {exc}', file=sys.stderr, flush=True)
            return 1
        if i + 1 < args.iterations:
            time.sleep(args.interval)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
