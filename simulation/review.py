"""Isolated SOC, BIA and OPA using original API validation in a private process."""
import json
import os
import secrets
import sys
from simulation.exercise import directory, events, read, save, ROOT, now, single_writer


def candidates(rows):
    for r in rows:
        if r['simulation'] is not True or r['execution_allowed'] is not False:
            raise ValueError('scope')
        flags=r['decisions']
        if r['kind']=='WEB':
            if (flags['V8.1'] and r['inference']['event']['priority']==1 and
                r['scores']['V8.1']==r['inference']['event']['score'] and
                (flags['RF V8'] or flags['LSTM']) and flags['SIEM']):
                yield r
        elif r['kind']=='DDoS' and flags['RF E0'] and flags['HistGradientBoosting'] and flags['XGBoost']:
            yield r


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
    row=next(r for r in candidates(events(folder)) if r['scenario']==scenario)
    if row['run_id']!=uid or row['kind']!=state['kind']:
        raise ValueError('correlation')
    web=row['kind']=='WEB'
    if severity=='critical' and (web or not dispatch or len(reason.strip())<24):
        raise ValueError('critical requires documented impact and explicit crisis review')
    if dispatch and severity!='critical':
        raise ValueError('not critical')
    load_dotenv(ROOT/'.env',override=False)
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
            alert=dict(schema_version='1.0',event_id=score['event_id'] if web else 'EVT-'+row['event_id'],
                alert_id='ALT-'+suffix,detector='gradient_boosting' if web else 'random_forest',
                model_version='8.1' if web else 'rf-e0-v1',predicted_label='ATTACK',
                attack_score=row['scores']['V8.1' if web else 'RF E0'],severity=severity,service_id=service,
                attack_type='WEB Reconnaissance' if web else 'DDoS',attack_type_source='soc_qualification',
                timestamp=score['decision_timestamp'] if web else row['available_utc'].replace('+00:00','Z'),
                simulation=True)
            post('alerts',alert)
            result=dict(run_id=uid,scenario=scenario,source_event=row['event_id'],T4=utc_now(),T5=None,T6=None,T7=None,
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
            return result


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
