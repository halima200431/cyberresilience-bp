"""Local sunset orchestration. All final transitions still require the business API."""
from datetime import datetime,timezone
from typing import Literal
from uuid import UUID
from threading import Lock
import hashlib,json,os,time,re,sqlite3,logging
from fastapi import Depends,HTTPException
from pydantic import BaseModel,ConfigDict,Field
from app import bank_review as journal, prealert_panel as panel
from app.integration import APIError,incident_id,now
from api.risk_evaluation_schemas import RiskEvaluationResponse
from api.database import Database, Conflict, canonical
from api.soc_grc import SocEvaluationResponse
from api.soar_repository import IsolatedIncidents
from api.soar_schemas import Incident
from api.soar_schemas import IsolatedIncident
from api.isolated_policy import isolated_incident_allowed
from api.v81_review_signal import THRESHOLD,MAX_AGE,stamp

class Investigation(BaseModel):
    model_config=ConfigDict(extra='forbid')
    action:Literal['take','note','confirm','false_positive','inconclusive','close','evaluate','qualify','create_alert','approve_simulated']
    reason:str=Field(default='',max_length=2000)
    revision:int=Field(ge=0,strict=True)
    request_id:UUID
    attack_type:str|None=Field(default=None,max_length=100)
    evidence_note:str|None=Field(default=None,max_length=1000)
    evaluation_id:UUID|None=None
    confirmed:bool=Field(default=False,strict=True)
    severity:Literal['low','medium','high','critical']|None=None

class ReactiveApproval(BaseModel):
    model_config=ConfigDict(extra='forbid')
    request_id:UUID
    evaluation_sha256:str=Field(pattern=r'^[0-9a-f]{64}$')
    reason:str=Field(max_length=2000)
    confirmed:Literal[True]


def evaluation_digest(result):
    return hashlib.sha256(canonical(result).encode()).hexdigest()


def isolated_creation_allowed(result):
    return isolated_incident_allowed(result)


def isolated_id(origin,key):
    return 'SIM-INC-'+hashlib.sha256((origin+':'+key).encode()).hexdigest()


class Decision(BaseModel):
    username:str=Field(min_length=1,max_length=100)
    password:str=Field(min_length=1,max_length=512)
    decision:Literal['approved','rejected']
    reason:str=Field(min_length=3,max_length=2000)


class SoarSettings(BaseModel):
    model_config=ConfigDict(extra='forbid')
    paused:bool=Field(strict=True)

def register(app,backend,auth,same_origin,valid_id,accounts, *, isolated=None):
    guard=Lock()
    if isolated is None and os.getenv('RESILIX_ISOLATED_INCIDENTS')=='true':
        candidate=IsolatedIncidents(Database(journal.ROOT/'data/studio-isolated-simulation/incidents.sqlite3'))
        try:
            candidate.initialize()
        except (OSError,ValueError,sqlite3.Error):
            logging.getLogger(__name__).warning('Stockage de simulation indisponible')
        else:
            isolated=candidate

    def simulate(origin,key,request_id,actor,reason,context,result):
        ident=isolated_id(origin,key)
        material=dict(origin=origin,key=key,request_id=request_id,actor=actor,reason=reason,context=context)
        old=isolated.approval(ident)
        if old:
            if any(old[k]!=v for k,v in material.items()):
                raise Conflict('Une autre approbation existe déjà')
            if isolated.get(ident):
                return isolated.read_studio(ident)
        if not isolated_creation_allowed(result):
            raise journal.ReviewConflict('Creation de cet incident isole refusee par OPA')
        c,decision=result['context'],result['opa_decision']
        payload=IsolatedIncident.model_validate(dict(schema_version='1.0',incident_id=ident,
            event_id=ident.replace('SIM-INC-','SIM-EVT-'),alert_id=ident.replace('SIM-INC-','SIM-ALT-'),
            risk_id=c['risk_id'],service_id=c['service_id'],attack_type=c['attack_type'],
            severity=decision['source_severity'],workflow_action=decision['recommended_action'],
            timestamp=old['incident']['timestamp'] if old else now(),simulation=True,
            human_approval_required=True)).model_dump(mode='json')
        material.update(evaluation=result,incident=payload,playbook={
            'workflow':'soar/workflows/incident-intake.json',
            'action':decision['recommended_action'],'workaround':c['workaround']})
        isolated.approve(ident,request_id,material)
        isolated.create_approved(ident)
        return isolated.read_studio(ident)

    @app.get('/studio-api/simulated-incidents/{identifier}')
    def simulated_detail(identifier:str,sid=Depends(auth)):
        if not accounts.get(sid):
            raise HTTPException(403,'Compte individuel requis')
        if isolated is None or not re.fullmatch(r'SIM-INC-[a-f0-9]{64}',identifier):
            raise HTTPException(404,'Dossier de simulation indisponible')
        result=isolated.read_studio(identifier)
        if result is None:
            raise HTTPException(404,'Dossier de simulation inconnu')
        return dict(result, transport=isolated.get_incident_status(identifier),
                    **isolated.orchestration(identifier))

    def soar_admin(sid):
        allowed={name.strip() for name in os.getenv('RESILIX_SOAR_ADMIN_ACCOUNTS','').split(',') if name.strip()}
        actor=accounts.get(sid)
        return actor if actor in allowed else None

    from frontend_gateway.soc_operations import register_soc
    register_soc(app,backend,auth,same_origin,accounts,soar_admin,isolated,simulate,isolated_creation_allowed,isolated_id)

    @app.get('/studio-api/isolated-soar')
    def isolated_soar(probe:bool=False,sid=Depends(auth)):
        if not accounts.get(sid):
            raise HTTPException(403,'Compte individuel requis')
        is_admin=bool(soar_admin(sid))
        if probe and not is_admin:
            raise HTTPException(403,'Administration SOAR requise')
        try:
            engine=backend().get('/api/v1/isolated-soar/engine',**({'probe':True} if probe else {}))
        except (APIError,ValueError,HTTPException):
            engine=None
        incidents=[]
        if isolated:
            for incident in isolated.list_studio():
                state=isolated.get_incident_status(incident['incident_id'])
                if state:
                    incidents.append(dict(incident=incident,transport=state))
        return dict(engine=engine,admin=is_admin,incidents=incidents)

    @app.post('/studio-api/isolated-soar/settings',dependencies=[Depends(same_origin)])
    def soar_settings(body:SoarSettings,sid=Depends(auth)):
        actor=soar_admin(sid)
        if actor is None or isolated is None:
            raise HTTPException(403,'Administration SOAR requise')
        isolated.set_paused(actor,body.paused)
        return {'paused':body.paused}

    @app.post('/studio-api/isolated-soar/{identifier}/dispatch',dependencies=[Depends(same_origin)])
    def dispatch_simulation(identifier:str,sid=Depends(auth)):
        if not simulated_detail(identifier,sid)['incident']:
            raise HTTPException(409,'Création isolée incomplète')
        try:
            return backend().post('/api/v1/isolated-soar/'+identifier+'/dispatch',{})
        except APIError:
            raise HTTPException(409,'Remise non confirmée. Consultez son état avant toute nouvelle tentative.') from None
    with journal.store() as db:
        db.execute("CREATE TABLE IF NOT EXISTS studio_cases(id TEXT PRIMARY KEY,record TEXT NOT NULL)")
    def persist(key,item):
        item['updated']=now()
        with journal.store() as db:
            db.execute("INSERT INTO studio_cases VALUES (?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record",(key,json.dumps(item,allow_nan=False)))
    def cases():
        with journal.store() as db:
            return {k:json.loads(v) for k,v in db.execute('SELECT * FROM studio_cases')}
    def validate_key(key):
        if not re.fullmatch('[a-f0-9]{64}',key):
            raise HTTPException(404,'Préalerte inconnue')

    def live_overview():
        try:
            report=backend().get('/api/v1/live/overview')
            return report if isinstance(report.get('v81_review'),dict) else None
        except (APIError,ValueError,AttributeError,HTTPException):
            return None

    def live_review():
        return (live_overview() or {}).get('v81_review',{'status':'UNAVAILABLE'})

    def timestamp(value):
        try:
            return stamp(value)
        except (ValueError,TypeError,OverflowError,OSError):
            return None

    def find_evaluation(db,key,request_id):
        row=db.execute("""SELECT record FROM preliminary_evaluations WHERE review_id=?
             AND json_extract(CASE WHEN json_valid(record) THEN record ELSE '{}' END,'$.studio_request.id')=?
             LIMIT 1""",(key,request_id)).fetchone()
        return json.loads(row[0]) if row else None

    def check_evaluation_request(db,key,expected):
        prior=find_evaluation(db,key,expected['id'])
        if prior:
            if prior['studio_request']!=expected:
                raise journal.ReviewConflict('Identifiant de requête déjà utilisé')
            return None
        entry=journal.case_from_store(db,key)
        if entry is None:
            raise KeyError(key)
        if (entry['revision']!=expected['revision'] or entry['decision']!='En investigation'
                or not journal.eligible_review(key,entry)):
            raise journal.ReviewConflict('Investigation et preuves valides requises à cette révision')
        return entry

    def evaluate_preview(key,body,actor):
        reason=body.reason.strip()
        if body.severity is None or len(reason)<5:
            raise ValueError('Gravité hypothétique et justification requises')
        expected=dict(id=str(body.request_id),actor=actor,revision=body.revision,
                      reason=reason,severity=body.severity)
        with journal.store() as db:
            db.execute('CREATE TABLE IF NOT EXISTS preliminary_evaluations (review_id TEXT NOT NULL, record TEXT NOT NULL)')
            db.execute('BEGIN')
            entry=check_evaluation_request(db,key,expected)
        if entry is None:
            return
        try:
            record=panel.evaluate(backend(),key,entry,'GRC / BIA et OPA',body.severity,record_result=False)
            record['result']=RiskEvaluationResponse.model_validate(record['result']).model_dump(mode='json')
        except (APIError,ValueError,KeyError,TypeError,AttributeError,HTTPException) as exc:
            logging.getLogger(__name__).warning('Aperçu GRC/OPA refusé pour %s : %s',key,type(exc).__name__)
            if isinstance(exc, panel.UnknownThreat):
                raise HTTPException(422,str(exc)) from None
            raise HTTPException(502,'Évaluation GRC/OPA indisponible ou décision invalide') from None
        record.update(studio_request=expected,review_key=key,
                      evidence_reference=(entry.get('audit') or {}).get('snapshot_provenance'))
        with journal.store() as db:
            db.execute('BEGIN IMMEDIATE')
            if check_evaluation_request(db,key,expected) is not None:
                db.execute('INSERT INTO preliminary_evaluations VALUES (?,?)',
                           (key,json.dumps(record,ensure_ascii=False,allow_nan=False)))

    def alert_preview(entry, records):
        qualification = entry.get('qualification') or {}
        if (entry['decision'] != 'En investigation' or entry.get('alert_id')
                or qualification.get('qualification', {}).get('attack_type') != 'WEB Reconnaissance'):
            return None
        return next((record for record in records
                     if record.get('studio_request', {}).get('revision') == entry['revision']
                     and record.get('qualification_request_id') == qualification.get('request_id')
                     and record.get('scope') == 'QUALIFIED_PREALERT_PREVIEW_ONLY'), None)

    def create_alert(key, body, actor):
        reason = body.reason.strip()
        if not body.confirmed or len(reason) < 5:
            raise ValueError('Corroboration humaine et justification requises')
        with journal.store() as db:
            db.execute('BEGIN IMMEDIATE')
            entry = journal.case_from_store(db, key)
            if not entry or entry['revision'] != body.revision or not journal.eligible_review(key, entry):
                raise journal.ReviewConflict('Révision ou preuves indisponibles')
            preview = alert_preview(entry, panel.history(key, path=journal.PATH))
            if not preview:
                raise journal.ReviewConflict('Qualification WEB et évaluation de la révision requises')
            payload = dict(review_key=key, severity=preview['input']['severity'], service_id='SVC-PORTAL-DEMO',
                           justification=reason, simulation=True)
            from api.prealert_bridge import PrealertQualificationResponse
            result = PrealertQualificationResponse.model_validate(backend().post('/api/v1/prealerts/qualify', payload))
            if (result.review_key, result.severity, result.service_id) != (key, payload['severity'], payload['service_id']):
                raise journal.ReviewConflict('Association de l’alerte non confirmée')
            status = 'Alerte SOC associée'
            event = dict(format=journal.REVIEW_FORMAT, actor=actor, action='create_alert',
                         previous_status=entry['decision'], reason=reason, evidence_reference=key,
                         expected_revision=body.revision, request_id=str(body.request_id),
                         qualification_id=result.qualification_id, evaluation_id=preview['studio_request']['id'])
            stamp = now()
            db.execute('UPDATE reviews SET decision=?,notes=?,alert_id=?,updated=? WHERE id=?',
                       (status, reason, result.alert_id, stamp, key))
            db.execute('INSERT INTO review_history VALUES (?,?,?,?,?)',
                       (key, status, json.dumps(event, ensure_ascii=False), result.alert_id, stamp))

    def project(k,e,live,dossier=None,detail=False,checked=None):
        candidate=e['review']['candidate']
        date=candidate.get('trigger_window_utc')
        checked=time.time() if checked is None else checked
        end=timestamp(date)
        scored=timestamp(candidate.get('trigger_scored_utc'))
        created=timestamp(e.get('first_seen_utc'))
        age=checked-end if end is not None else None
        current=live.get('candidate') or {}
        active=(age is not None and 0<=age<=MAX_AGE and live.get('status')=='REVIEW_CANDIDATE'
                and current.get('trigger_input_sha256')==k)
        technical=('ACTIVE' if active else 'ARCHIVE' if age is not None and age>MAX_AGE else
                   'BLOCKED' if age is None or age<0 or live.get('status') in ('BLOCKED','UNAVAILABLE')
                   else 'NO_RECENT_SCORE')
        expires=datetime.fromtimestamp(end+MAX_AGE,timezone.utc).isoformat() if end is not None else None
        timing=dict(window_end_utc=date if end is not None else None,
                    scored_utc=candidate.get('trigger_scored_utc') if scored is not None else None,
                    first_seen_utc=e.get('first_seen_utc') if created is not None else None,
                    assessed_utc=datetime.fromtimestamp(checked,timezone.utc).isoformat(),
                    freshness_expires_utc=expires,
                    window_to_score_s=round(scored-end,3) if end is not None and scored is not None and scored>=end else None,
                    score_to_first_seen_s=round(created-scored,3) if scored is not None and created is not None and created>=scored else None)
        eligible=journal.eligible_review(k,e)
        actions=list(journal.TRANSITIONS.get(e['decision'],{})) if eligible else []
        if eligible and e['decision']=='En investigation':
            actions.append('evaluate')
        result=dict(id=k,score=candidate['trigger_score'],date=date,threshold=THRESHOLD,
                    service='SVC-PORTAL-DEMO',fresh=active,technical_status=technical,
                    status=e['decision'],actions=actions,timing=timing,
                    action_blocker=None if actions else ('Dossier clôturé ou transition indisponible' if eligible else 'Preuves historiques insuffisantes'))
        if detail:
            evaluations=panel.history(k,path=journal.PATH)
            if eligible and alert_preview(e, evaluations):
                actions.append("create_alert")
            simulated=isolated.read_studio(isolated_id('V8.1',k)) if isolated else None
            result.update(simulated=simulated,evaluation_id=None,
                          evidence=e['review'],audit=e.get('audit'),first_seen_utc=e.get('first_seen_utc'),
                          dossier=dossier,history=e['history'],revision=e['revision'],alert_id=e['alert_id'],
                          qualification=e.get('qualification'),evaluations=evaluations,
                          operational_blocker=('Exécution SOAR interdite. Création réservée au dépôt de simulation et a une decision OPA applicable.'
                          if isolated else 'Exécution SOAR interdite. Dépôt isolé indisponible pour la création.'))
        return result

    @app.get('/studio-api/reviews')
    def reviews(key:str|None=None,summary:bool=False,sid=Depends(auth)):
        if not accounts.get(sid):
            raise HTTPException(403,'Compte individuel requis')
        if summary:
            if key is not None:
                validate_key(key)
            overview=live_overview()
            live=(overview or {}).get('v81_review',{'status':'UNAVAILABLE'})
            active_key=(live.get('candidate') or {}).get('trigger_input_sha256')
            snapshot=journal.dashboard(active_key,key)
            checked=time.time()
            def compact(pair):
                return project(*pair,live,checked=checked) if pair else None
            counts=snapshot['counts']
            active=compact(snapshot['active'])
            return dict(live=overview,isolated_incidents=isolated.list_studio() if isolated else [],items=[compact(pair) for pair in snapshot['rows']],
                        latest=compact(snapshot['latest']),active=active,
                        counts=dict(active=None if live.get('status') in ('BLOCKED','UNAVAILABLE') else int(bool(active and active['fresh'])),
                                    pending=counts.get('À examiner',0),investigating=counts.get('En investigation',0),
                                    closed=counts.get('Clôturé',0),open=snapshot['open_total'],total=snapshot['total']),
                        assessed_utc=datetime.fromtimestamp(checked,timezone.utc).isoformat(),
                        selected=project(key,snapshot['detail'],live,cases().get(key),detail=True,checked=checked)
                        if snapshot['detail'] else None)
        if key is not None:
            validate_key(key)
            entry=journal.read_case(key)
            if entry is None:
                raise HTTPException(404,'Préalerte inconnue')
            return project(key,entry,live_review(),cases().get(key),detail=True)
        live=live_review()
        return [project(k,e,live) for k,e in journal.entries().items()]

    @app.post('/studio-api/reviews/{key}',dependencies=[Depends(same_origin)])
    def investigate(key:str,body:Investigation,sid=Depends(auth)):
        validate_key(key)
        actor=accounts.get(sid)
        if not actor:
            raise HTTPException(403,'Compte individuel requis')
        try:
            if body.action!='qualify' and (body.attack_type is not None or body.evidence_note is not None):
                raise ValueError('Type et références réservés à la qualification')
            if (body.action not in ('approve_simulated','create_alert') and body.confirmed
                    or body.action!='approve_simulated' and body.evaluation_id is not None):
                raise ValueError('Confirmation réservée à la simulation isolée')
            if body.action=='approve_simulated':
                raise HTTPException(409,"Ouvrez l’alerte dans le SOC pour une décision finale et une approbation.")
            elif body.action=='create_alert':
                create_alert(key,body,actor)
            elif body.action=='evaluate':
                evaluate_preview(key,body,actor)
            else:
                if body.severity is not None:
                    raise ValueError('Gravité réservée à l’évaluation hypothétique')
                qualification=None
                if body.action=='qualify':
                    qualification=dict(attack_type=(body.attack_type or '').strip(),
                                       evidence_note=(body.evidence_note or '').strip())
                    panel.validate_threat(qualification["attack_type"])
                journal.transition(key,body.action,body.reason,actor,body.revision,str(body.request_id),
                                   qualification=qualification)
        except KeyError:
            raise HTTPException(404,'Préalerte inconnue') from None
        except (journal.ReviewConflict,Conflict) as exc:
            raise HTTPException(409,str(exc)) from None
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from None
        except sqlite3.Error:
            raise HTTPException(503,'Journal de revue temporairement indisponible') from None
        return project(key,journal.read_case(key),live_review(),cases().get(key),detail=True)

    @app.post('/studio-api/reactive/{aid}',dependencies=[Depends(same_origin)])
    def reactive(aid:str,body:ReactiveApproval|dict|None=None,sid=Depends(auth)):
        if not accounts.get(sid):
            raise HTTPException(403,'Compte individuel requis')
        if isinstance(body,dict):
            try:
                body=ReactiveApproval.model_validate(body) if body else None
            except ValueError:
                raise HTTPException(422,'Approbation RF invalide') from None
        with guard:
            api=backend()
            try:
                alert=api.get('/api/v1/alerts/'+valid_id(aid))
                if (alert.get('alert_id')!=aid or alert.get('detector')!='random_forest'
                        or alert.get('attack_type_source')!='soc_qualification'
                        or alert.get('attack_type')!='DDoS' or alert.get('simulation') is not True):
                    raise HTTPException(409,'Alerte SOC qualifiée requise')
                key='reactive-'+aid
                existing=cases().get(key)
                if body is not None:
                    raise HTTPException(409,'Approbation à effectuer depuis le dossier SOC')
                if existing:
                    result=dict(existing)
                    result.update(approval_available=False,
                                  evaluation_sha256=evaluation_digest(existing['evaluation']),
                                  simulated=isolated.read_studio(isolated_id('RF',aid)) if isolated else None)
                    return result
                result=api.post('/api/v1/grc/incidents/evaluate',dict(alert_id=aid,incident_id=incident_id(alert)))
                item=dict(evaluation=result,actor=accounts[sid],
                          status='Aperçu enregistré · création et envoi indisponibles dans cette instance')
                persist(key,item)
                return dict(item,approval_available=False,
                            evaluation_sha256=evaluation_digest(result))
            except (Conflict,journal.ReviewConflict) as exc:
                raise HTTPException(409,str(exc)) from None
            except (ValueError,TypeError,KeyError):
                raise HTTPException(502,'Contrat de simulation invalide') from None
            except (APIError,sqlite3.Error):
                raise HTTPException(502,'Évaluation indisponible') from None

    @app.post('/studio-api/incidents/{iid}/decision',dependencies=[Depends(same_origin)])
    def decision(iid:str,body:Decision,sid=Depends(auth)):
        if accounts.get(sid)!=body.username:
            raise HTTPException(403,'Compte différent')
        try:
            scope='isolated-soar' if re.fullmatch(r'SIM-INC-[a-f0-9]{64}',iid) else 'incidents'
            return backend().post('/api/v1/'+scope+'/'+valid_id(iid)+'/decision',
                 dict(simulation=True,decision=body.decision,reason=body.reason,timestamp=now()),
                 reviewer=(body.username,body.password))
        except APIError:
            raise HTTPException(409,'Décision refusée ou expirée') from None
