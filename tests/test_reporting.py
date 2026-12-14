from io import BytesIO
import json
import pytest
from app.reporting import collect
from app.report_pdf import pdf_bytes

ALERT={'alert_id':'ALT-DEMO-01','event_id':'EVT-DEMO-01','severity':'critical','detector':'random_forest','model_version':'E0','simulation':True,'timestamp':'2026-12-14T12:00:00Z','attack_score':.97,'attack_type':'DDoS','attack_type_source':'simulation_context','service_id':'SVC-PORTAL-DEMO','token':'do-not-export'}
INC={'incident_id':'INC-DEMO-01','alert_id':ALERT['alert_id'],'event_id':ALERT['event_id'],'severity':'critical','simulation':True}
BASE='/api/v1/dashboard/incidents/INC-DEMO-01/evaluation'
STATUS='/api/v1/incidents/INC-DEMO-01/status'
SNAP={'context':{'risk_id':'RISK-001','risk_score':16,'rto_minutes':240,'rpo_minutes':60,'workaround':'Continuité simulée, examen humain requis.'},'assessment':{'probability':4,'impact':4,'risk_score':16,'assessment_basis':'inherent','probability_rationale':'Exemple synthétique uniquement'},'opa_decision':{'classification':'critical','escalation_required':True,'execution_allowed':False,'reason':'Examen requis'}}
STATE={'incident_id':INC['incident_id'],'event_id':INC['event_id'],'dispatch_status':'accepted','workflow_status':'acknowledged','created_at':'2026-12-14T12:01:00Z','dispatch_completed_at':'2026-12-14T12:02:00Z','decision':None,'execution_allowed':False,'simulation':True}
class Fake:
    def __init__(self,extra=None):self.calls=[];self.data={'/api/v1/alerts/ALT-DEMO-01':ALERT,'/api/v1/dashboard/detections':[{'event_id':ALERT['event_id'],'detection_id':'DET-DEMO','predicted_label':'ATTACK','attack_score':.97,'alert':ALERT},{'event_id':'EVT-other','attack_score':.99}],BASE:SNAP,STATUS:STATE};self.data.update(extra or {})
    def get(self,path,**kw):
        self.calls.append((path,kw));v=self.data.get(path)
        if v is None:raise RuntimeError('private API message')
        return v
    def post(self,*args,**kw):raise AssertionError('No mutations allowed')

def dossier(api=None,kind='incident',selected=None,incidents=None,evaluations=None):
    return collect(api or Fake(),kind=kind,selected=selected or (INC if kind=='incident' else ALERT),alerts=[ALERT],incident_page=[INC] if incidents is None else incidents,evaluations=evaluations or {})

def test_ack_not_approval_and_pdf():
    r=dossier();s=json.dumps(r,ensure_ascii=False);assert 'do-not-export' not in s and 'EVT-other' not in s
    assert any('Revue humaine' in x['étape'] and x['état']=='Non établie' for x in r['steps'])
    assert any(x['data'].get('rto_minutes')==240 for x in r['sections'])
    pdf=pdf_bytes(r);assert pdf.startswith(b'%PDF') and len(pdf)>3000

def test_alert_only_incomplete_not_global_absence():
    r=dossier(kind='alert',incidents=[]);assert r['incident_ids']==[]
    assert any('absence globale' in n for n in r['notes'])
    assert not any('SOAR ·' in x['title'] for x in r['sections'])

def test_session_correlated_only():
    r=dossier(kind='alert',incidents=[],evaluations={'wrong':dict(SNAP,source_alert=dict(ALERT,event_id='OTHER')),'right':dict(SNAP,source_alert=ALERT)})
    assert len([s for s in r['sections'] if '(session)' in s['title']])==3

def test_mismatched_status_ignored():
    r=dossier(Fake({STATUS:dict(STATE,event_id='OTHER')}));assert any('Statut ignoré' in n for n in r['notes'])
    assert not any('SOAR ·' in s['title'] for s in r['sections'])

def test_individual_decision_and_redaction():
    r=dossier(Fake({STATUS:dict(STATE,decision={'incident_id':INC['incident_id'],'decision':'approved','reason':'test token=TOPSECRET','decider_id':'private-user','timestamp':'2026-12-14T12:03:00Z','simulation':True,'execution_allowed':False})}))
    s=json.dumps(r,ensure_ascii=False);assert 'TOPSECRET' not in s and 'private-user' not in s
    assert any(x['état']=='approved' for x in r['steps'])

def test_read_failure_report_still_available():
    r=dossier(Fake({BASE:None,STATUS:None}));assert any('Lecture non confirmée' in x['état'] for x in r['sources']);assert 'private API message' not in json.dumps(r)
    assert pdf_bytes(r).startswith(b'%PDF')

def test_v81_and_replay_provenance():
    a=dict(ALERT,detector='gradient_boosting',model_version='8.1',score_id='SC1')
    api=Fake({'/api/v1/alerts/ALT-DEMO-01':a,'/api/v1/surveillance':[{'score':{'score_id':'SC1','event_id':a['event_id'],'replay':True,'test_only':True,'score':.9},'ingested_at':'2026-12-14T12:01:00Z'},{'score':{'score_id':'SC2','event_id':a['event_id']}}]})
    r=dossier(api,kind='alert',selected=a,incidents=[]);assert len([x for x in r['sections'] if x['title']=='Surveillance V8.1'])==1
    assert any(x['data'].get('replay') is True for x in r['sections'])
    assert not any(p=='/api/v1/dashboard/detections' for p,_ in api.calls)

def test_long_reason_pdf():
    r=dossier(Fake({BASE:dict(SNAP,opa_decision=dict(SNAP['opa_decision'],reason='Texte détaillé <&> '+('raison '*1000)))}));assert pdf_bytes(r).startswith(b'%PDF')
