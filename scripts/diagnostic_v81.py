"""Local read-only diagnostic. No inference, traffic, writes, credentials or actions."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from api.live_soc import snapshot, V81_SHA, RF_SHA


def digest(path, expected):
    if not path.is_file():
        return 'ABSENT'
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024*1024), b''):
            h.update(block)
    return 'SHA256_OK' if h.hexdigest() == expected else 'SHA256_DIFFERENT'


def main():
    d = snapshot()
    ref = ROOT.parent/'artifacts/proactive/20261211-220603-1b0274e9/results/windows_scored.csv'
    v = d['v81']; q = d['v81_review']
    result = {'scope': 'LOCAL_DIAGNOSTIC_READ_ONLY',
              'models': {'v81': digest(ROOT/'ai/proactive_v81/models/ai.joblib', V81_SHA),
                         'rf': digest(ROOT/'models/random_forest.joblib', RF_SHA)},
              'reference_training': digest(ref, '0105afe55eb2afe6454d076a5deacd7f90421fba6f3bf3ae62e83c0e5dda6b25'),
              'health': {k:x['availability'] for k,x in d['health'].items()},
              'source_quality': d['pipeline']['sources'],
              'coverage': d['coverage'], 'authorized_zero_count':d['coverage_audit']['authorized_zero_count'],
              'fully_observed_windows':d['features']['fully_observed_windows'],
              'history_count': v['history_score_count'], 'recent_report_scores':len(v['current_scores']),
              'fresh_verified_scores':sum(x['recent'] for x in q.get('timeline', [])),
              'scorer_status':v.get('scorer_status'), 'window_states':v.get('window_states'),
              'scorer_reasons':v.get('reasons'), 'new_scores':v.get('new_scores'),
              'threshold':q['threshold'], 'hold_seconds':q['hold_seconds'],
              'review_status':q['status'], 'review_blockers':q['blockers'],
              'candidate':q['candidate'], 'operational':False,
              'limits': ['Sensor production completeness not established.',
                         'Training equivalence not established.', 'No independent live detection performance established.']}
    print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))

if __name__ == '__main__':
    main()
