"""Read-only experimental review candidate; never creates incidents or sends traffic."""
import hashlib
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import re

from demo_lab.sensors import feature_engineering as fe, live_pipeline as lp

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


class SnapshotError(ValueError):
    """A bounded diagnostic message safe for the API projection."""


def audit_grid(report, now):
    if (report['schema_version'], report['audit_revision'], report['state'], report['scope']) != (
            1, '04B.2', 'RUNNING', 'LOCAL_BANK_COVERAGE_DIAGNOSTIC_ONLY'):
        raise SnapshotError('Audit incompatible ou bloqué')
    if (report['coverage'] != 'UNVERIFIED_PARTIAL' or
            any(report[k] is not False for k in ('live_scoring_ready', 'rf_ready', 'v81_ready')) or
            any(report[k] != 0 for k in ('window_summary_mismatches', 'authorized_zero_count', 'model_ready_windows'))):
        raise SnapshotError('Réconciliation ou contrat audit incohérent')
    generated, upstream, cutoff = (stamp(report[k]) for k in
                                   ('generated_utc', 'upstream_generated_utc', 'cutoff_utc'))
    holdback = report['holdback_seconds']
    generation = report['observation_generation']
    if (not -5 <= now-generated <= MAX_AGE or not -5 <= now-upstream <= MAX_AGE
            or upstream > generated or holdback not in (30, 60)
            or cutoff != int((upstream-holdback)//STEP)*STEP
            or type(generation['rowid_max']) is not int or generation['rowid_max'] < 0
            or not HEX.fullmatch(generation['sha256'])):
        raise SnapshotError('Génération ou fraîcheur audit invalide')
    windows = report['windows']
    if (report['window_count'] != 30 or
            [w['start'] for w in windows] != list(range(int(cutoff)-900, int(cutoff), STEP))):
        raise SnapshotError('Grille audit discontinue')
    if set(report['sources']) != set(SOURCES):
        raise SnapshotError('Liste de sources audit incompatible')
    for w in windows:
        if (type(w['start']) is not int or w['end'] != w['start']+STEP
                or w['status'] != 'DIAGNOSTIC_ONLY' or w['live_scoring_ready'] is not False
                or w['v81_model_input'] is not None or not HEX.fullmatch(w['observation_digest'])
                or set(w['sources']) != set(SOURCES) or not isinstance(w['observed_features'], dict)):
            raise SnapshotError('Fenêtre audit incomplète ou incompatible')
    for source in SOURCES:
        value = report['sources'][source]
        if (value['read_usable'] is not True or value['container']['running'] is not True
                or not value['container']['generation']
                or value['continuity']['state'] != 'OBSERVED_OVERLAP_STABLE'
                or any(value['continuity'][key] != 0 for key in
                       ('disappeared', 'changed', 'new_in_overlap'))):
            raise SnapshotError(source + ': stabilité de la source non confirmée')
    return {w['start']: w for w in windows}


def history_window(report, window, start):
    if (window['end'] != start+STEP or window['status'] != 'DIAGNOSTIC_ONLY'
            or window['live_scoring_ready'] is not False or window['v81_model_input'] is not None
            or window['upstream_summary_match'] is not True or window['feature_issues']
            or not HEX.fullmatch(window['observation_digest'])):
        raise SnapshotError('Fenêtre audit incompatible')
    for source in SOURCES:
        sample = window['sources'][source]
        overlap = report['sources'][source]['continuity']
        count = sample['native_count']
        if (not overlap['overlap_start'] <= start < start+STEP <= overlap['overlap_end']
                or type(count) is not int or count < 0 or type(sample['sqlite_count']) is not int
                or sample['sqlite_count'] != count
                or sample['state'] != ('OBSERVED_RECORDS_RECONCILED' if count else 'ZERO_IN_RECONCILED_SNAPSHOT')
                or any(sample[key] != 0 for key in ('not_in_sqlite', 'not_in_native_snapshot', 'payload_conflicts'))
                or sample['coverage_verified'] is not False or sample['zero_authorized_for_model'] is not False):
            raise SnapshotError(source + ': historique natif et SQLite non réconcilié')


def check_snapshot(v, latest, pipeline, features, scores, now):
    evidence = v['snapshot_evidence']
    audit = evidence['audit']
    digest = lp.snapshot_digest(audit)
    if digest != evidence['audit_sha256'] or stamp(v['audit_generated_utc']) != stamp(audit['generated_utc']):
        raise SnapshotError('Le score ne correspond pas à son audit')
    consumed_grid = audit_grid(audit, now)
    latest_grid = audit_grid(latest, now)
    audited = stamp(audit['generated_utc'])
    latest_time = stamp(latest['generated_utc'])
    prepared = stamp(v['generated_utc'])
    if latest_time < audited or audited > prepared or not -5 <= now-prepared <= MAX_AGE:
        raise SnapshotError('Ordre des publications incohérent')
    if latest_time == audited and lp.snapshot_digest(latest) != digest:
        raise SnapshotError('Deux contenus pour la même révision audit')
    if any(latest['sources'][s]['container']['generation'] != audit['sources'][s]['container']['generation']
           for s in SOURCES):
        raise SnapshotError('Génération de capteur modifiée depuis le score')
    proof = evidence['features']
    if (fe.matching_feature_proof(features, audit, now) is None
            or proof not in [fe.feature_proof(features), *features.get('snapshot_proofs', [])]
            or any(proof[k] != audit[k] for k in ('upstream_generated_utc', 'cutoff_utc', 'observation_generation'))
            or proof['window_summary_mismatches'] != 0
            or not stamp(audit['upstream_generated_utc']) <= stamp(proof['generated_utc']) <= prepared):
        raise SnapshotError('Features sans preuve pour le snapshot audité')
    upstream = stamp(audit['upstream_generated_utc'])
    pipeline_time = stamp(pipeline['generated_utc'])
    pipeline_cutoff = stamp(pipeline['cutoff_utc'])
    if (pipeline['state'] != 'RUNNING' or pipeline['window_seconds'] != STEP
            or pipeline['holdback_seconds'] != audit['holdback_seconds']
            or latest['holdback_seconds'] != audit['holdback_seconds']
            or not -5 <= now-pipeline_time <= MAX_AGE
            or pipeline_time < stamp(latest['upstream_generated_utc'])
            or pipeline_cutoff != int((pipeline_time-pipeline['holdback_seconds'])//STEP)*STEP
            or (pipeline_time == stamp(latest['upstream_generated_utc'])
                and pipeline['observation_generation'] != latest['observation_generation'])
            or (pipeline_time == upstream and pipeline['observation_generation'] != audit['observation_generation'])):
        raise SnapshotError('Pipeline incompatible avec la génération auditée')
    p_windows = pipeline['windows']
    if len(p_windows) != pipeline['window_count'] or len(p_windows) > 30:
        raise SnapshotError('Grille Pipeline invalide')
    published = {}
    for w in p_windows:
        start = w['start']
        if (type(start) is not int or start%STEP or start in published or w['end'] != start+STEP
                or not pipeline_cutoff-900 <= start < pipeline_cutoff or not HEX.fullmatch(w['observation_digest'])):
            raise SnapshotError('Fenêtre Pipeline invalide')
        published[start] = w['observation_digest']
    empty = lp.snapshot_digest([])
    needed = set()
    for r in scores:
        end = stamp(r['window_end_utc'])
        scored = stamp(r['scored_utc'])
        if scored > prepared or end > stamp(audit['cutoff_utc']):
            raise SnapshotError('Horodatage du score hors snapshot')
        if 0 <= now-end <= MAX_AGE and scored-end <= MAX_AGE:
            needed.update(range(int(end)-330, int(end), STEP))
    for start in needed:
        if start not in consumed_grid or start not in latest_grid or not pipeline_cutoff-900 <= start < pipeline_cutoff:
            raise SnapshotError('Historique du score hors de la grille vérifiable')
        before, after = consumed_grid[start], latest_grid[start]
        history_window(audit, before, start)
        history_window(latest, after, start)
        if (any(after[k] != before[k] for k in ('observation_digest', 'observed_features', 'sources'))
                or published.get(start, empty) != before['observation_digest']):
            raise SnapshotError('Historique du score révisé depuis son audit')
    return dict(audit_sha256=digest, audit_utc=audit['generated_utc'],
                latest_audit_utc=latest['generated_utc'], pipeline_utc=audit['upstream_generated_utc'],
                features_utc=proof['generated_utc'], cutoff_utc=audit['cutoff_utc'],
                scorer_report_utc=v['generated_utc'],
                pipeline_to_features_report_s=round(stamp(proof['generated_utc'])-upstream, 3),
                pipeline_to_audit_report_s=round(audited-upstream, 3),
                audit_to_scorer_report_s=round(prepared-audited, 3),
                scorer_report_age_at_api_s=round(now-prepared, 3))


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
            meta=health.get(key,{})
            availability=meta.get('availability')
            if availability != 'FRESH':
                if availability=='BLOCKED':
                    out['blockers'].append(key + ': rapport bloqué (' + str(meta.get('reported_reason') or meta.get('reported_state') or 'motif inconnu')[:150] + ')')
                else:
                    out['blockers'].append(key + ': rapport non récent ou indisponible (' + str(availability) + ')')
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
        scores = v.get('scores')
        if not isinstance(scores, list) or len(scores) > 30:
            return block('Liste de scores invalide')
        try:
            provenance = check_snapshot(v, a, p, f, scores, now)
        except SnapshotError as exc:
            return block(str(exc))
        if not scores:
            out['snapshot_provenance'] = provenance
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
                                  delay_seconds=round(scored-end, 3),
                                  score_to_report_prepared_seconds=round(stamp(v['generated_utc'])-scored, 3),
                                  freshness_remaining_seconds=round(max(0, MAX_AGE-(now-end)), 3))
        out['snapshot_provenance'] = provenance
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
