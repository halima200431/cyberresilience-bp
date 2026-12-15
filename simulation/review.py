"""Isolated SOC, BIA and OPA using original API validation in a private process."""
import json
import os
import secrets
import sys
from simulation.exercise import directory, events, read, save, ROOT, now, single_writer
from simulation.prealert import admissible, QUALIFICATION_TYPE


def candidates(rows,contract=None):
    """Source windows of admissible pre-alerts (WEB) and alerts (DDoS), first episode first.

    WEB: frozen V8.1 decision alone (strict crossing, 120 s hold). Comparators and the SIEM rule
    are recorded as corroboration but are not required, otherwise no anticipation is possible.
    DDoS: RF E0 class DDoS (argmax), comparators recorded as corroboration.
    """
    rows=list(rows)
    for r in rows:
        if r['simulation'] is not True or r['execution_allowed'] is not False:
            raise ValueError('scope')
    by={r['event_id']:r for r in rows if 'event_id' in r}
    for a in admissible(rows,contract):
        yield by[a['source_event']]


def review(uid,scenario,severity,reason,confirm,dispatch=False):
    from dotenv import load_dotenv
    from fastapi.testclient import TestClient
    from ai.proactive_v81.adapt_v81 import adapt
    from api.main import create_app
    from api.soar_repository import utc_now
    from api.soar_dispatch import SoarDispatcher
    if confirm is not True or not reason.strip() or severity not in ('medium','high','critical'):
        raise ValueError('manual qualification required')
    folder=directory(uid)
    state=read(folder/'state.json')
    if state['status'] not in ('Lecture','Pause','Terminé','Finalisation'):
        raise ValueError('not eligible')
    row=next(r for r in candidates(events(folder),state.get('contract')) if r['scenario']==scenario)
    if row['run_id']!=uid or row['kind']!=state['kind']:
        raise ValueError('correlation')
    web=row['kind']=='WEB'
    if severity=='critical' and (web or not dispatch or len(reason.strip())<24):
        raise ValueError('critical requires documented impact and explicit crisis review')
    if dispatch and severity!='critical':
        raise ValueError('not critical')
    load_dotenv(ROOT/'.env',override=False)
    # Exercise-only Splunk scope, captured before the API is isolated from Splunk.
    exercise_splunk={k:v for k,v in os.environ.items() if k.startswith('SPLUNK_')}
    os.environ.update(SIMULATION_MODE='true',SPLUNK_ENABLED='false',SOAR_DISPATCH_ENABLED='false',
                      OPA_URL='http://127.0.0.1:8181',OPA_DECISION_PATH='/v1/data/resilix/incident/decision')
    token=secrets.token_urlsafe(32)
    report=folder/('review-'+scenario+'.json')
    suffix=uid+'-'+scenario
    with single_writer(folder/'soc.lock'):
        if report.exists():
            raise ValueError('existing review')
        with TestClient(create_app(db_path=folder/'soc.sqlite',token=token)) as client:
            client.headers['Authorization']='Bearer '+token
            def post(route,data):
                response=client.post('/api/v1/'+route,json=data)
                response.raise_for_status()
                return response.json()
            service='SVC-PORTAL-DEMO'
            if web:
                score=adapt(row['inference'],uid,service,test_only=True)
                post('surveillance',score)
            signal=next(a for a in admissible(events(folder),state.get('contract')) if a['source_event']==row['event_id'])
            alert=dict(schema_version='1.0',event_id=score['event_id'] if web else 'EVT-'+row['event_id'],
                alert_id='ALT-'+suffix,detector='gradient_boosting' if web else 'random_forest',
                model_version='8.1' if web else 'rf-e0-v1',predicted_label='ATTACK',
                attack_score=row['scores']['V8.1' if web else 'RF E0'],severity=severity,service_id=service,
                attack_type='WEB Reconnaissance' if web else 'DDoS',attack_type_source='soc_qualification',
                timestamp=score['decision_timestamp'] if web else row['available_utc'].replace('+00:00','Z'),
                simulation=True)
            post('alerts',alert)
            result=dict(run_id=uid,scenario=scenario,source_event=row['event_id'],signal=signal['event_id'],
                        signal_type=signal['record_type'],T4=utc_now(),T5=None,T6=None,T7=None,
                        qualification=reason,alert=alert,execution_allowed=False,simulation=True,soar='Non demandé')
            save(report,result)
            incident='INC-'+suffix
            evaluation=post('grc/incidents/evaluate',dict(alert_id=alert['alert_id'],incident_id=incident))
            if evaluation['opa_decision']['execution_allowed'] is not False:
                raise ValueError('unsafe')
            result.update(T5=utc_now(),evaluation=evaluation)
            save(report,result)
            if evaluation['soar_payload'] and dispatch:
                # Dedicated lab webhook only. Never reuse the live banking workflow by default.
                enabled=os.getenv('EXERCISE_N8N_ENABLED')=='true'
                sender=SoarDispatcher(enabled=enabled,url=os.getenv('EXERCISE_N8N_URL',''),
                                      token=os.getenv('EXERCISE_N8N_TOKEN',''))
                client.app.state.soar_dispatcher=sender
                post('incidents',evaluation['soar_payload'])
                status=client.get('/api/v1/incidents/'+incident+'/status')
                status.raise_for_status()
                data=status.json()
                result.update(soar=data['dispatch_status'],incident_id=incident)
                if data['dispatch_status']=='accepted':
                    result['T6']=data['dispatch_completed_at']
                save(report,result)
            publish_qualification(folder,result,exercise_splunk)
            return result


def publish_qualification(folder,result,env):
    """SOC decision trail to the exercise Splunk scope. HEC receipt is not proof of indexing."""
    from simulation.transport import publish
    ev=result.get('evaluation') or {}
    record=dict(record_type='qualification',sourcetype=QUALIFICATION_TYPE,
                event_id=f"{result['run_id']}-QUAL-{result['scenario']}",run_id=result['run_id'],
                scenario=result['scenario'],signal=result['signal'],alert_id=result['alert']['alert_id'],
                severity=result['alert']['severity'],T4=result['T4'],T5=result['T5'],T6=result['T6'],
                risk_score=(ev.get('assessment') or {}).get('risk_score'),
                opa_action=(ev.get('opa_decision') or {}).get('recommended_action'),
                soar=result['soar'],available_utc=now(),simulation=True,execution_allowed=False)
    save(folder/f"qualification-{result['scenario']}.json",record)
    return publish(folder,[record],env)


def decide(uid,scenario,username,password,decision,reason):
    from api.database import Database
    from api.reviewer_auth import ReviewerAuth
    from api.soar_repository import SoarRepository, utc_now
    from api.soar_schemas import HumanDecisionRequest
    folder=directory(uid)
    if scenario!='Friday':
        raise ValueError('scope')
    path=folder/'review-Friday.json'
    with single_writer(folder/'soc.lock'):
        result=read(path)
        if not result['T6'] or result['T7'] or result['execution_allowed'] is not False:
            raise ValueError('not awaiting approval')
        reviewer=ReviewerAuth().authenticate(username,password)
        if not reviewer:
            raise ValueError('authentication')
        data=HumanDecisionRequest(decision=decision,reason=reason,timestamp=utc_now(),simulation=True)
        stored,_=SoarRepository(Database(folder/'soc.sqlite')).record_human_decision(
            dict(data.model_dump(),incident_id=result['incident_id'],decider_id=reviewer,execution_allowed=False))
        result.update(human=stored,T7=stored['timestamp'])
        save(path,result)


if __name__=='__main__':
    review(**json.load(sys.stdin))
