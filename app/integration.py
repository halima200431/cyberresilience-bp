"""Local integration client and data-only adapters. No attack generation or remediation."""
import csv
import hashlib
import io
import json
import math
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from api.schemas import FEATURES, DetectionRequest, Alert
from api.proactive_contract import THRESHOLD, validate_surveillance
from ai.proactive_v81.adapt_v81 import adapt
from splunk.publish_v81 import publish_file, SplunkError

ROOT = Path(__file__).resolve().parents[1]
HISTORICAL = ROOT / 'ai/proactive_v81/evidence/test_scored.csv'
REPORT = ROOT / 'ai/proactive_v81/evidence/test_report.json'

class APIError(RuntimeError):
    pass


def local_url(value):
    p = urlsplit(value)
    if p.scheme != 'http' or p.hostname not in ('127.0.0.1', 'localhost', '::1') or p.username or p.password or p.path not in ('', '/') or p.query or p.fragment or not p.port:
        raise ValueError('URL API HTTP locale avec port explicite requise')
    return value.rstrip('/')


class Client:
    def __init__(self, url, token, transport=None):
        self.url = local_url(url)
        if not token.strip():
            raise ValueError('API_TOKEN absent de la configuration locale')
        self.token = token
        self.transport = transport

    def request(self, method, path, *, payload=None, params=None, reviewer=None):
        # Fixed local API, no proxy, redirect or automatic retry. Individual Basic
        # authentication replaces (never supplements) the shared service bearer.
        if not path.startswith('/') or path.startswith('//') or '?' in path or '#' in path:
            raise ValueError('Chemin API invalide')
        headers = {} if reviewer else {'Authorization': 'Bearer ' + self.token}
        try:
            with httpx.Client(base_url=self.url, trust_env=False, follow_redirects=False, timeout=25, transport=self.transport) as c:
                r = c.request(method, path, headers=headers, json=payload, params=params, auth=reviewer)
        except httpx.HTTPError:
            raise APIError('API indisponible ou réponse incertaine ; vérifier avant toute répétition.') from None
        if r.status_code not in (200, 201):
            raise APIError(f'API HTTP {r.status_code} — opération non confirmée ; consulter le service local.')
        try:
            return r.json()
        except ValueError:
            raise APIError('Réponse JSON invalide') from None

    def get(self, path, **params):
        return self.request('GET', path, params=params)

    def post(self, path, payload, reviewer=None):
        return self.request('POST', path, payload=payload, reviewer=reviewer)


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')


def digest(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()[:24]


def incident_id(alert):
    return 'INC-UI-' + digest(alert['alert_id'])


def read_rf_csv(raw, limit=50):
    if len(raw) > 20_000_000:
        raise ValueError('CSV limité à 20 Mo')
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
    headers = reader.fieldnames or []
    if len(headers) != len(set(headers)) or set(headers) not in (set(FEATURES), set(FEATURES)|{'Label'}):
        raise ValueError('CSV E0 prétraité : 78 noms exacts, Label facultatif')
    rows = []
    for row in reader:
        if None in row or any(v is None for v in row.values()):
            raise ValueError('Ligne CSV incomplète')
        values = {k: float(row[k]) for k in FEATURES}
        if not all(math.isfinite(v) and abs(v) <= 3.4028234663852886e38 for v in values.values()):
            raise ValueError('Valeur non finie ou hors limites')
        rows.append(values)
        if len(rows) == limit:
            break
    if not rows:
        raise ValueError('CSV vide')
    return rows


def rf_request(features, session, index, timestamp, severity, known_ddos):
    return DetectionRequest.model_validate(dict(schema_version='1.0', event_id='EVT-UI-'+digest(session,index), service_id='SVC-PORTAL-DEMO', severity=severity,
        attack_type='DDoS' if known_ddos else 'UNKNOWN', attack_type_source='simulation_context' if known_ddos else 'unknown', timestamp=timestamp, simulation=True, features=features)).model_dump(mode='json')


def historical_records(scenario, path=HISTORICAL):
    """Select a short, explicitly demonstration-only excerpt at annotated first decision.

    Reads saved predictions, never recomputes scores or uses target labels as inputs.
    """
    report = json.loads(REPORT.read_text(encoding='utf-8'))
    opportunity = next(x for x in report['methods']['ai']['metrics']['opportunities'] if x['scenario']==scenario)
    first = int(opportunity['first_decision'])
    records=[]
    with Path(path).open(encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f):
            t=int(row['end'])
            if row['scenario']!=scenario or not first-150 <= t <= first+30:
                continue
            records.append({'time':t,'sourcetype':'resilix:v81:score','event':dict(version='8.1',scenario=scenario,window_end=t,score=float(row['ai_score']),threshold=THRESHOLD,hold_seconds=120,mode='ai',raw_priority=int(row['ai_raw']),ai_priority=int(row['ai_priority']),rule=int(row['rule']),priority=int(row['ai_priority']),action_mode='human_review',replay=True)})
    if not records or not any(r['event']['priority'] for r in records):
        raise ValueError('Extrait historique incomplet')
    return sorted(records,key=lambda r:r['time'])


def normalize_scores(records, run_id):
    if not records or len(records)>1000:
        raise ValueError('Importer entre 1 et 1000 fenêtres par démonstration')
    scores = [adapt(r,run_id,'SVC-PORTAL-DEMO',test_only=True) for r in records]
    seen=set(); last={}
    for s in scores:
        if s['score_id'] in seen or s['window_end'] <= last.get(s['scenario'],''):
            raise ValueError('Fenêtres dupliquées ou désordonnées')
        seen.add(s['score_id']); last[s['scenario']]=s['window_end']
    return scores


def qualify(score, severity, confirmed=False):
    validate_surveillance(score)
    if not confirmed or not score['priority'] or score['qualification_status']!='pending_review':
        raise ValueError('Qualification explicite d’une priorité requise')
    return Alert.model_validate(dict(schema_version='1.0',event_id=score['event_id'],alert_id='ALT-UI-'+digest(score['event_id']),detector='gradient_boosting',model_version='8.1',predicted_label='ATTACK',attack_score=score['score'],severity=severity,service_id=score['service_id'],attack_type='WEB Reconnaissance',attack_type_source='soc_qualification',timestamp=score['decision_timestamp'],simulation=True)).model_dump(mode='json',exclude_none=True)


def continuity(rto_minutes, detection_ai, detection_rules, phase_after_start, downstream, recovery):
    """Hypothetical exercise; recovery measured from simulated interruption, not detection."""
    vals = [rto_minutes,detection_ai,detection_rules,phase_after_start,downstream,recovery]
    if not all(math.isfinite(v) and v >= 0 for v in vals) or rto_minutes <= 0:
        raise ValueError('Durées non négatives et RTO positif requis')
    out={}
    for key, detection in [('IA',detection_ai),('Règles',detection_rules)]:
        prepared=detection+downstream
        start=max(phase_after_start,prepared)
        duration=start+recovery-phase_after_start
        out[key]={'detection_s':detection,'preparation_s':prepared,'marge_avant_interruption_s':phase_after_start-prepared,'indisponibilite_simulee_s':duration,'rto_s':rto_minutes*60,'rto_respecte_simulation':duration<=rto_minutes*60}
    return out


def publish_demo_hec(records, run_id, confirmed=False, root=None):
    """Explicit one-shot HEC submission; original publisher and receipt are reused."""
    normalize_scores(records,run_id)
    if not confirmed:
        raise ValueError('Confirmer que le run n’a jamais été indexé avant envoi HEC')
    if os.getenv('SPLUNK_ENABLED','').lower() != 'true':
        raise ValueError('HEC désactivé dans la configuration locale')
    endpoint=urlsplit(os.getenv('SPLUNK_HEC_URL',''))
    if endpoint.scheme!='https' or endpoint.hostname not in ('localhost','127.0.0.1','::1'):
        raise ValueError('HEC HTTPS local requis pour la recette')
    directory=Path(root or ROOT/'data/integration128/hec')/run_id
    try:
        directory.mkdir(parents=True,exist_ok=False)
    except FileExistsError:
        raise ValueError('Tentative HEC déjà réservée pour ce run ; vérifier Splunk et le reçu, aucun renvoi automatique') from None
    source=directory/'scores.jsonl'
    with source.open('x',encoding='utf-8') as f:
        for row in records: f.write(json.dumps(row,allow_nan=False)+'\n')
    try:
        count=publish_file(source,directory/'receipt.jsonl',run_id,test_only=True)
    except (SplunkError,OSError,ValueError):
        raise APIError('Envoi HEC non confirmé ou partiel ; consulter le reçu local et Splunk. Ne pas renvoyer automatiquement.') from None
    return {'run_id':run_id,'hec_accepted':count,'indexation_verified':False,'simulation':True,'test_only':True}
