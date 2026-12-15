"""Post-hoc evaluation of completed exercises. Annotations are joined only here, after inference.

Every window or flow of the run is counted (no selection of correct detections). The result
is a functional demonstration on already-used historical test data, never an independent
validation. Usage: python scripts/evaluation_exercices.py [run_id ...]
"""
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from simulation import exercise as ex, prealert  # noqa: E402
from simulation.models import local  # noqa: E402


def confusion(pred, truth):
    tp = sum(p and t for p, t in zip(pred, truth)); fp = sum(p and not t for p, t in zip(pred, truth))
    fn = sum(t and not p for p, t in zip(pred, truth)); tn = len(pred) - tp - fp - fn
    div = lambda a, b: a / b if b else None
    precision, recall = div(tp, tp + fp), div(tp, tp + fn)
    return dict(n=len(pred), TP=tp, FP=fp, FN=fn, TN=tn, accuracy=div(tp + tn, len(pred)), precision=precision,
                recall=recall, F1=div(2 * precision * recall, precision + recall) if precision and recall else None,
                FPR=div(fp, fp + tn), FNR=div(fn, fn + tp))


def web(folder, state, rows):
    # The target column of the frozen V8.1 test file is the evaluation label. Never a model input.
    path = next(local(k) for k in state['contract']['sources'] if k.endswith('proactive_v81\\20261212-025922-a2eaa46b\\results\\test_scored.csv')
                or k.replace('\\', '/').endswith('proactive_v81/20261212-025922-a2eaa46b/results/test_scored.csv'))
    with path.open(encoding='utf-8-sig') as f:
        target = {(r['scenario'], int(r['end'])): r['target'] == '1' for r in csv.DictReader(f)}
    keep = [r for r in rows if (r['scenario'], r['historical']) in target]
    truth = [target[r['scenario'], r['historical']] for r in keep]
    methods = {k: confusion([r['decisions'][k] for r in keep], truth) for k in keep[0]['decisions']}
    for m in methods.values():
        m['FP_per_hour'] = m['FP'] * 120 / (m['FP'] + m['TN']) if m['FP'] + m['TN'] else None
    alerts = prealert.admissible(rows, state['contract'])
    return dict(windows=len(rows), evaluated=len(keep), positives=sum(truth), methods=methods,
                episodes=ex.metrics(rows), prealerts=prealert.timing(alerts, ex.metrics(rows)),
                note='Fenêtres actives de l’extrait Wheeler/Wilson (jeu de test historique V8, déjà exploité).')


def ddos(folder, state, rows):
    truth = [r['truth'] == 'DDoS' for r in rows]
    out = dict(flows=len(rows), methods={k: confusion([r['decisions'][k] for r in rows], truth) for k in rows[0]['decisions']})
    out['by_phase'] = {p: {k: confusion([r['decisions'][k] for r in rows if r.get('phase') == p], [r['truth'] == 'DDoS' for r in rows if r.get('phase') == p])
                           for k in ('RF E0', 'P99')} for p in ('A', 'B', 'D') if any(r.get('phase') == p for r in rows)}
    out['alerts'] = [{k: a[k] for k in ('event_id', 'historical', 'score', 'corroboration')} for a in prealert.admissible(rows, state['contract'])]
    out['note'] = ('Friday CICIDS2017 : même capture que l’entraînement E0 (lignes identiques à train.csv exclues). '
                   'Démonstration fonctionnelle, non indépendante. Minute sans fuseau : aucun MTTD en secondes.')
    return out


def evaluate(uid):
    folder = ex.directory(uid)
    state = ex.read(folder / 'state.json')
    if state['status'] != 'Terminé':
        raise ValueError('run not completed')
    rows = ex.events(folder)
    runtime = [r['processing_ms'] for r in rows]
    result = dict(run_id=uid, kind=state['kind'], generated_utc=datetime.now(timezone.utc).isoformat(), category='DEMONSTRATION_FONCTIONNELLE_HISTORIQUE',
                  independent_test=False, model=state['contract']['model'], sources=state['contract']['sources'],
                  runtime_ms=dict(median=median(runtime), max=max(runtime)),
                  **(web(folder, state, rows) if state['kind'] == 'WEB' else ddos(folder, state, rows)))
    out = ROOT / 'docs/validation2026' / f"exercice-{state['kind'].lower()}-{uid[:12]}.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False), encoding='utf-8')
    return out, result


if __name__ == '__main__':
    ids = sys.argv[1:] or [p.parent.name for p in ex.history() if ex.read(p)['status'] == 'Terminé'][:2]
    for uid in ids:
        path, r = evaluate(uid)
        print(path.relative_to(ROOT), json.dumps(r.get('methods', {}).get('V8.1' if r['kind'] == 'WEB' else 'RF E0')))
