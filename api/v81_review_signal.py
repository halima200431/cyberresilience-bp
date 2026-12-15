"""Read-only experimental review candidate; never creates incidents or sends traffic."""
import hashlib
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import re

THRESHOLD = 0.8223336775570512
HOLD = 120
STEP = 30
MAX_AGE = 180
SHA = '71d0cf081ea3f2fe20e7ca6bfc541a61f527ae4b4dcc586d66b7b03edba1d8f9'
SCOPE = 'LOCAL_BANK_RECONCILED_SNAPSHOT_EXPERIMENT_ONLY'
POLICY = 'active_buckets_reconciled_snapshot_v1'
SOURCES = ('suricata', 'tstat', 'wazuh', 'aminer')
HEX = re.compile(r'[a-f0-9]{64}')


def stamp(s):
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        raise ValueError('timezone required')
    return d.timestamp()


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat()


def review_signal(runtime, reports, health, now):
    """Only current, persisted and scoped scores; not a certified detector.

    Frozen policy: strict raw threshold, then hold up to 120 s, reset at gaps.
    No historical-only candidates, no interpolation, no labels inferred.
    """
    out = dict(scope='LOCAL_BANK_EXPERIMENTAL_REVIEW_ONLY',
               origin='OBSERVED_LOCAL_BANK_RECONCILED_SNAPSHOT',
               model_sha256=SHA, threshold=THRESHOLD, hold_seconds=HOLD,
               coverage='UNVERIFIED_PARTIAL', live_scoring_ready=False,
               operational=False, execution_allowed=False,
               human_review_required=True, status='BLOCKED', blockers=[],
               evaluated_utc=utc(now), candidate=None, timeline=[])
    def block(reason):
        out['blockers'].append(reason)
        return out
    try:
        for key in ('pipeline', 'features', 'coverage', 'v81'):
            if health.get(key, {}).get('availability') != 'FRESH':
                out['blockers'].append(key + ': rapport non récent ou indisponible')
        if out['blockers']:
            return out
        v = reports['v81']; a = reports['coverage']; p = reports['pipeline']
        f = reports['features']
        if (v.get('scope') != SCOPE or v.get('policy') != POLICY or
                v.get('model_sha256') != SHA or v.get('model_integrity') != 'VERIFIED'):
            return block('Contrat ou intégrité V8.1 non confirmé')
        for r in (v, a, p, f):
            if r.get('coverage') != 'UNVERIFIED_PARTIAL' or r.get('live_scoring_ready') is not False:
                return block('Contrat expérimental incohérent')
        if (a.get('authorized_zero_count') != 0 or a.get('model_ready_windows') != 0 or
                v.get('authorized_zero_count') != 0 or v.get('model_ready_windows') != 0 or
                a.get('window_summary_mismatches') != 0 or f.get('window_summary_mismatches') != 0):
            return block('Réconciliation ou politique des zéros incohérente')
        # A newer audit must first be consumed by the scorer. Do not mix generations.
        if stamp(v['audit_generated_utc']) != stamp(a['generated_utc']):
            return block('Synchronisation du score avec le dernier audit en attente')
        for source in SOURCES:
            s = a['sources'][source]
            if (s.get('read_usable') is not True or s['container'].get('running') is not True or
                    s['continuity'].get('state') != 'OBSERVED_OVERLAP_STABLE'):
                return block(source + ': stabilité de la source non confirmée')
        scores = v.get('scores')
        if not isinstance(scores, list) or len(scores) > 30:
            return block('Liste de scores invalide')
        if not scores:
            out['status'] = 'NO_SCORE'
            return out
        items = {}
        path = Path(runtime)/'v81_qualified_snapshot/scores.sqlite3'
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
            db.execute('PRAGMA query_only=ON')
            for r in scores:
                ident = r['input_sha256']
                end = stamp(r['window_end_utc']); scored = stamp(r['scored_utc'])
                val = r['conditional_snapshot_score']
                if (not isinstance(ident, str) or not HEX.fullmatch(ident) or
                        r.get('scope') != SCOPE or r.get('policy') != POLICY or r.get('model_sha256') != SHA or
                        r.get('coverage') != 'UNVERIFIED_PARTIAL' or r.get('live_scoring_ready') is not False or
                        r.get('reconciled_history_slots') != 11 or type(r.get('active_history_rows')) is not int or
                        not 1 <= r['active_history_rows'] <= 11 or end % STEP or not end <= scored <= now or
                        type(val) not in (int, float) or not math.isfinite(val) or not 0 <= val <= 1):
                    return block('Score hors contrat')
                record = db.execute('SELECT window_end,payload FROM scores WHERE input_sha256=?', (ident,)).fetchone()
                if not record or record[0] != end or len(record[1]) > 65536 or json.loads(record[1]) != r:
                    return block('Score non confirmé dans le stockage local')
                if end in items:
                    return block('Révisions concurrentes dans le rapport courant')
                items[end] = dict(window_end_utc=utc(end), scored_utc=utc(scored), score=val,
                                  input_sha256=ident, age_seconds=round(now-end, 3),
                                  delay_seconds=round(scored-end, 3))
        last = None; trigger = None
        for end, item in sorted(items.items()):
            fresh = 0 <= stamp(item['scored_utc'])-end <= now-end <= MAX_AGE
            if not fresh or last is None or end-last != STEP:
                trigger = None
            raw = item['score'] > THRESHOLD
            if fresh and raw:
                trigger = item
            active = fresh and trigger is not None and end-stamp(trigger['window_end_utc']) <= HOLD
            item.update(recent=fresh, raw_threshold=raw, priority=active,
                        trigger_window_utc=trigger['window_end_utc'] if active else None)
            out['timeline'].append(item)
            last = end
        latest = out['timeline'][-1]
        if not latest['recent']:
            out['status'] = 'NO_RECENT_SCORE'
        elif not latest['priority']:
            out['status'] = 'BELOW_THRESHOLD'
        else:
            # Identity derived from actual persisted input. No side effects or SOC mutation.
            out['status'] = 'REVIEW_CANDIDATE'
            out['candidate'] = dict(latest, candidate_id=hashlib.sha256(
                ('v81-review:'+latest['input_sha256']).encode()).hexdigest(),
                trigger_input_sha256=trigger['input_sha256'],
                trigger_score=trigger['score'],
                trigger_scored_utc=trigger['scored_utc'],
                audit_utc=v['audit_generated_utc'])
        return out
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return block('Preuves locales absentes, illisibles ou incohérentes')
