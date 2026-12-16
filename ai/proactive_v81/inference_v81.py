"""Bounded, causal inference on already aggregated, unlabeled 30 s windows.
No collection, training, network I/O, alert qualification or mitigation.
"""
import argparse
import csv
import hashlib
import io
import json
import math
from collections import deque
from pathlib import Path
from threading import RLock

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

import proactive as p
import v81

ROOT = Path(__file__).resolve().parent
MODEL_SHA256 = '71d0cf081ea3f2fe20e7ca6bfc541a61f527ae4b4dcc586d66b7b03edba1d8f9'
FIELDS = ('scenario', 'start', 'end', *p.FEATURES)


def validate_window(row):
    if set(row) != set(FIELDS):
        raise ValueError('exact unlabeled window schema required')
    scenario = row['scenario']
    if not isinstance(scenario, str) or not scenario.strip() or scenario != scenario.strip():
        raise ValueError('invalid scenario identifier')
    result = {'scenario': scenario}
    for k in ('start', 'end'):
        v = row[k]
        if isinstance(v, bool) or not isinstance(v, (int, np.integer)):
            raise ValueError('integer timestamp required: ' + k)
        result[k] = int(v)
        if not 0 <= result[k] <= 253402300799:
            raise ValueError('timestamp outside supported range')
    if result['start'] % 30 or result['end'] - result['start'] != 30:
        raise ValueError('aligned 30-second window required')
    for k in p.FEATURES:
        v = row[k]
        if isinstance(v, bool) or not isinstance(v, (int, float, np.integer, np.floating)):
            raise ValueError('numeric observation required: ' + k)
        v = float(v)
        if not math.isfinite(v) or not 0 <= v <= np.finfo(np.float32).max / 16:
            raise ValueError('invalid observation: ' + k)
        result[k] = v
    return result


class InferenceV81:
    """One instance per replay/session. State is in memory; restart requires replay.

    The previous 300 s of observations are retained for the frozen hard_positive
    feature variant. Missing slots are not imputed; the priority policy resets
    at a gap, while observed features follow the original V8.1 definition.
    """
    def __init__(self, model_file=ROOT / 'models/ai.joblib',
                 frozen_file=ROOT / 'evidence/selection_frozen.json'):
        raw = Path(model_file).read_bytes()
        if hashlib.sha256(raw).hexdigest() != MODEL_SHA256:
            raise ValueError('unexpected model SHA256: only the frozen trusted AI artifact is supported')
        obj = joblib.load(io.BytesIO(raw))
        self.model, self.meta = obj['model'], obj['meta']
        frozen = json.loads(Path(frozen_file).read_text(encoding='utf-8'))['policies']['ai']
        if self.meta != frozen or tuple(self.meta['base']) != p.FEATURES:
            raise ValueError('frozen metadata mismatch')
        if (self.meta['mode'], self.meta['variant'], self.meta['step'], self.meta['hold_seconds']) != ('ai', 'hard_positive', 30, 120):
            raise ValueError('unsupported policy')
        if self.meta['threshold'] != 0.8223336775570512:
            raise ValueError('unexpected frozen threshold')
        if len(self.meta['features']) != 56 or self.model.n_features_in_ != 56:
            raise ValueError('unexpected feature count')
        self._state = {}
        self._lock = RLock()

    def score_window(self, row):
        r = validate_window(row)
        s, t = r['scenario'], r['start']
        with self._lock:
            old = self._state.get(s, ())
            if old and t <= old[-1][0]['start']:
                raise ValueError('duplicate or out-of-order window: ' + s)
            # delta_past300 includes observations whose start == t-300.
            # Do not discard observed feature history solely because of a gap.
            recent = [(w, score) for w, score in old if w['start'] >= t - 300]
            history = [w for w, _ in recent] + [r]
            with threadpool_limits(limits=1):
                x, names = v81.matrix(history, self.meta['variant'])
                if names != self.meta['features'] or x.shape[1] != 56 or not np.isfinite(x).all():
                    raise ValueError('feature contract mismatch or non-finite transformed feature')
                score = float(self.model.predict_proba(x[-1:])[:, 1][0])
            if not math.isfinite(score) or not 0 <= score <= 1:
                raise ValueError('invalid model score')
            scores = [value for _, value in recent] + [score]
            rules = [w['scan_alerts'] > 0 or w['web_alerts'] > 0 for w in history]
            d = v81.decisions(v81.times(history), scores, self.meta['threshold'], self.meta['hold_seconds'], rules)
            event = dict(version='8.1', scenario=s, window_end=r['end'], score=score,
                         threshold=self.meta['threshold'], hold_seconds=self.meta['hold_seconds'],
                         mode='ai', raw_priority=int(d['raw'][-1]), ai_priority=int(d['ai'][-1]),
                         rule=int(rules[-1]), priority=int(d['ai'][-1]),
                         action_mode='human_review', replay=True)
            self._state[s] = deque([*recent, (r, score)], maxlen=11)
            return dict(time=r['end'], sourcetype='resilix:v81:score', event=event)


def read_windows(source):
    with Path(source).open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        if set(reader.fieldnames or ()) != set(FIELDS) or len(reader.fieldnames or ()) != len(FIELDS):
            raise ValueError('exact unlabeled CSV header required')
        for r in reader:
            if None in r or any(v is None for v in r.values()):
                raise ValueError('incorrect CSV row length')
            try:
                yield dict(scenario=r['scenario'], start=int(r['start']), end=int(r['end']),
                           **{k: float(r[k]) for k in p.FEATURES})
            except (ValueError, TypeError) as exc:
                raise ValueError('invalid CSV observation at line ' + str(reader.line_num)) from exc


def run_replay(source, out, service=None):
    """Score one complete chronological input, without overwriting an output.

    A failed run removes its own partial output. A new service is created by
    default; callers must not pass a used session for a full replay.
    """
    engine = service if service is not None else InferenceV81()
    out = Path(out)
    count = 0
    # Exclusive creation protects earlier evidence files.
    with out.open('x', encoding='utf-8', newline='\n') as f:
        try:
            for r in read_windows(source):
                f.write(json.dumps(engine.score_window(r), allow_nan=False) + '\n')
                count += 1
            if count == 0:
                raise ValueError('empty input')
        except BaseException:
            f.close()
            out.unlink()
            raise
    return count


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    print('Scored windows:', run_replay(args.input, args.out))
