"""Causal experimental pre-alerts (WEB, V8.1) and alerts (DDoS, RF E0) for isolated exercises.

Decisions are read only from the model outputs computed during the exercise. Annotations
(T0, T3, truth, phase) are never read here: they only serve the evaluation afterwards.
No threshold is changed, no score is created and no response action is possible.
"""
import math
from datetime import datetime

V81_SHA = '71d0cf081ea3f2fe20e7ca6bfc541a61f527ae4b4dcc586d66b7b03edba1d8f9'
RF_SHA = '000a90eeae683176b4de16798a7af352efc66dc5d9016f19069a5857ca868b87'
THRESHOLD = 0.8223336775570512
HOLD_S = 120
PREALERT_TYPE = 'resilix:exercise:prealert'
ALERT_TYPE = 'resilix:exercise:alert'
QUALIFICATION_TYPE = 'resilix:exercise:qualification'
FEATURES_V81 = ('flows', 'incomplete_tcp', 'udp', 'max_client_targets', 'max_client_ports', 'alerts', 'suricata',
                'aminer', 'high_alerts', 'scan_alerts', 'auth_failures', 'web_alerts')
# A new DDoS alert episode starts only after this many minutes without any RF E0 DDoS class.
DDOS_QUIET_MINUTES = 2
WEB_MESSAGE = 'Signal précurseur WEB — qualification SOC requise.'
DDOS_MESSAGE = 'Classification DDoS RF E0 — qualification SOC requise.'


def scope(r):
    if r.get('simulation') is not True or r.get('execution_allowed') is not False:
        raise ValueError('scope')


def finite(x, lo=0.0, hi=1.0):
    return type(x) in (int, float) and math.isfinite(x) and lo <= x <= hi


def web_checks(r, contract=None):
    """Return the list of failed admissibility checks for a V8.1 window (empty = admissible)."""
    failed = []
    env = r.get('inference') or {}
    e = env.get('event') or {}
    if r.get('kind') != 'WEB':
        failed.append('kind')
    if env.get('sourcetype') != 'resilix:v81:score' or e.get('version') != '8.1' or e.get('mode') != 'ai':
        failed.append('inference_envelope')
    if e.get('threshold') != THRESHOLD or e.get('hold_seconds') != HOLD_S or e.get('action_mode') != 'human_review':
        failed.append('frozen_policy')
    score = r.get('scores', {}).get('V8.1')
    if not finite(score) or score != e.get('score'):
        failed.append('score_traceability')
    elif int(score > THRESHOLD) != e.get('raw_priority'):
        failed.append('strict_threshold')
    if e.get('priority') != e.get('ai_priority'):
        failed.append('hold_contract')
    obs = r.get('observation') or {}
    if obs.get('end') != r.get('historical') or obs.get('end', 0) - obs.get('start', 0) != 30 or obs.get('start', 1) % 30:
        failed.append('window_alignment')
    if not all(finite(obs.get(k), 0.0, 3.4e38) for k in FEATURES_V81):
        failed.append('observation_quality')
    if contract is not None:
        if contract.get('model') != V81_SHA or contract.get('threshold') != THRESHOLD or contract.get('hold_s') != HOLD_S:
            failed.append('model_contract')
        if not contract.get('sources'):
            failed.append('provenance')
    try:
        datetime.fromisoformat(r['available_utc'])
    except (KeyError, TypeError, ValueError):
        failed.append('freshness_timestamp')
    return failed


def ddos_checks(r, contract=None):
    failed = []
    if r.get('kind') != 'DDoS':
        failed.append('kind')
    score = r.get('scores', {}).get('RF E0')
    if not finite(score):
        failed.append('score_traceability')
    elif score < 0.5:
        # predict() is argmax of predict_proba: a DDoS class requires p(DDoS) >= 0.5.
        failed.append('class_score_consistency')
    obs = r.get('observation') or {}
    if len(obs) != 78 or not all(type(v) in (int, float) and math.isfinite(v) for v in obs.values()):
        failed.append('feature_contract')
    if 'Label' in obs or 'truth' in obs:
        failed.append('label_leakage')
    if contract is not None:
        if contract.get('model') != RF_SHA or contract.get('base') != 78:
            failed.append('model_contract')
        if not contract.get('sources'):
            failed.append('provenance')
    try:
        datetime.fromisoformat(r['available_utc'])
    except (KeyError, TypeError, ValueError):
        failed.append('freshness_timestamp')
    return failed


def minute(text):
    return datetime.fromisoformat(text).timestamp() / 60


def detect(rows, contract=None):
    """Yield one record per causal episode, in the order of the rows.

    WEB: an episode opens on a strict raw crossing when the frozen V8.1 decision (with its
    120 s hold, reset on a missing slot) was not already active for the scenario.
    DDoS: an episode opens on an RF E0 DDoS class after DDOS_QUIET_MINUTES minutes without one.
    Windows that fail a check are reported, never promoted.
    """
    active, last, count = {}, {}, {}
    for r in rows:
        scope(r)
        name = r.get('scenario')
        if r.get('kind') == 'WEB':
            e = r.get('inference', {}).get('event', {})
            on = bool(r['decisions'].get('V8.1'))
            opened = on and e.get('raw_priority') == 1 and not active.get(name)
            active[name] = on
            if not opened:
                continue
            failed = web_checks(r, contract)
            record_type, sourcetype = 'prealert', PREALERT_TYPE
            corroboration = {k: bool(r['decisions'].get(k)) for k in ('RF V8', 'LSTM', 'SIEM')}
            score, message = r['scores']['V8.1'], WEB_MESSAGE
            extra = dict(threshold=THRESHOLD, hold_seconds=HOLD_S, hold_until=r['historical'] + HOLD_S,
                         window_start=r['observation'].get('start'), window_end=r['historical'])
        else:
            if r.get('kind') != 'DDoS' or not r.get('decisions', {}).get('RF E0'):
                continue
            now = minute(r['historical'])
            opened = name not in last or now - last[name] > DDOS_QUIET_MINUTES
            last[name] = now
            if not opened:
                continue
            failed = ddos_checks(r, contract)
            record_type, sourcetype = 'alert', ALERT_TYPE
            corroboration = {k: bool(r['decisions'].get(k)) for k in ('HistGradientBoosting', 'XGBoost', 'P99')}
            score, message = r['scores']['RF E0'], DDOS_MESSAGE
            extra = dict(decision_rule='argmax predict_proba (classe DDoS)', flow_minute=r['historical'])
        count[name] = count.get(name, 0) + 1
        yield dict(record_type=record_type, sourcetype=sourcetype,
                   event_id=f"{r['run_id']}-{'PRE' if record_type == 'prealert' else 'ALT'}-{name}-{count[name]:02}",
                   run_id=r['run_id'], kind=r['kind'], scenario=name, episode=count[name], source_event=r['event_id'],
                   seq=r['seq'], historical=r['historical'], score=score, admissible=not failed, failed_checks=failed,
                   corroboration=corroboration, message=message if not failed else 'Signal non admissible, non promu.',
                   status='PREALERTE_EXPERIMENTALE' if record_type == 'prealert' else 'ALERTE_DDOS_EXPERIMENTALE',
                   available_utc=r['available_utc'], processing_ms=r.get('processing_ms'),
                   provenance=dict(channel='EXERCICE_ISOLE_TRACES_ANNOTEES', model=(contract or {}).get('model'),
                                   sources=(contract or {}).get('sources')),
                   simulation=True, execution_allowed=False, independent_test=False, **extra)


def admissible(rows, contract=None):
    return [a for a in detect(rows, contract) if a['admissible']]


def timing(alerts, metrics):
    """Lead times from the historical trace clock only. Runtime delays are reported separately."""
    out = {}
    for a in alerts:
        if a['kind'] != 'WEB' or a['scenario'] in out:
            continue
        m = metrics.get('episodes', {}).get(a['scenario'], {})
        t0, t2, t3, t = m.get('T0'), m.get('T2'), m.get('T3'), a['historical']
        out[a['scenario']] = dict(
            prealert_window_end=t, T0=t0, T2=t2, T3=t3,
            after_T0_s=None if t0 is None else t - t0,
            window_overlaps_T0=t0 is not None and t - 30 < t0 <= t,
            before_rule_s=None if t2 is None else t2 - t,
            before_critical_s=None if t3 is None else t3 - t,
            processing_ms=a.get('processing_ms'))
    return out
