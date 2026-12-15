import json
from datetime import datetime, timezone
import httpx
import pytest
from demo_lab.sensors import soc_live_readiness as m

NOW=1797297000

def row(i,s,k,f):
    oid='native-'+str(i).zfill(64); t=NOW-30
    return oid,t,json.dumps(dict(observation_id=oid,event_time=t,source=s,kind=k,fields=f))

def test_signals_exclude_technical_training_relay_health_and_duplicates():
    a=row(1,'suricata','ids_observation',dict(time_basis='sensor_timestamp',quality='UNQUALIFIED_SIGNAL'))
    rows=[a,a,row(2,'suricata','ids_observation',dict(time_basis='sensor_timestamp',quality='CAPTURE_QUALITY')),
          row(3,'wazuh','manager_observation',dict(time_basis='original_log_time',quality='UNQUALIFIED_SIGNAL',relayed_suricata=True)),
          row(4,'aminer','analysis_observation',dict(time_basis='aminer_detection_timestamp',training_mode=True,quality='TRAINING')),
          row(5,'nginx','http_access',dict(path='/health',status=503)),
          row(6,'nginx','http_access',dict(path='/',status=503)),
          row(7,'wazuh','manager_observation',dict(time_basis='original_log_time',quality='UNQUALIFIED_SIGNAL',relayed_suricata=False)),
          row(8,'aminer','analysis_observation',dict(time_basis='aminer_detection_timestamp',training_mode=False,quality='UNQUALIFIED_SIGNAL')),
          row(9,'tstat','flow_observation',dict(flow_kind='tcp_nocomplete.csv',time_basis='flow_end')),
          row(10,'application','application',dict(event='login_refused'))]
    assert m.evidence(rows,NOW-60,NOW)==dict(application_refusals=1,http_5xx=1,suricata_review=1,wazuh_review=1,aminer_review=1,tstat_incomplete=1)

def alert(severity='critical',time=NOW-10):
    return dict(schema_version='1.0',event_id='event-1',alert_id='ALT-1',detector='baseline',model_version='test-qualified',predicted_label='ATTACK',attack_score=1.,severity=severity,service_id='SVC-PORTAL-DEMO',attack_type='Brute Force',attack_type_source='soc_qualification',timestamp=datetime.fromtimestamp(time,timezone.utc).isoformat().replace('+00:00','Z'),simulation=True)

@pytest.mark.parametrize('change', [{'simulation':False},{'attack_type_source':'simulation_context'},{'predicted_label':'BENIGN'},{'timestamp':'2020-01-01T00:00:00Z'}])
def test_not_eligible(change):
    assert not m.eligible(dict(alert(),**change),NOW)

def test_eligible():assert m.eligible(alert(),NOW)

# Exact existing backend payload generation; no network or real workflow in tests.
def handler(a,calls,fail=False,mismatch=False):
    def respond(req):
        calls.append(req.url.path); p=json.loads(req.content)
        if req.url.path.endswith('/evaluate'):
            critical=a['severity']=='critical'
            d=dict(policy_version='1.0.0',incident_id=p['incident_id'],risk_id='RISK-002',service_id=a['service_id'],attack_type=a['attack_type'],source_severity=a['severity'],input_valid=True,classification='critical' if critical else 'high',escalation_required=critical,recommended_action='request_crisis_review' if critical else 'request_analyst_review',reason='test',simulation=True,human_approval_required=True,execution_allowed=False)
            out=dict(source_alert=a,opa_decision=d,context=dict(service_id=a['service_id'],attack_type=a['attack_type'],risk_id='RISK-002'))
            out['soar_payload']=m.prepare_soar_payload(a,out)
            if mismatch:d['incident_id']='wrong'
            return httpx.Response(200,json=out)
        if fail:raise httpx.ReadTimeout('test')
        return httpx.Response(201,json=p)
    return respond

@pytest.mark.parametrize('severity,allow,expected,posts',[('medium',True,'EVALUATED',1),('critical',False,'CRISIS_REVIEW_NOT_ENABLED',1),('critical',True,'CRISIS_REVIEW_RECORDED',2)])
def test_policy_and_approval_boundary(tmp_path,severity,allow,expected,posts):
    a=alert(severity); calls=[]; db=m.local_db(tmp_path/'r.db')
    with httpx.Client(base_url='http://127.0.0.1:8010',transport=httpx.MockTransport(handler(a,calls))) as c:
        assert m.review(c,db,a,allow)['status']==expected
        assert len(calls)==posts
        if expected!='CRISIS_REVIEW_NOT_ENABLED':
            assert m.review(c,db,a,allow)['status']==expected
            assert len(calls)==posts
    db.close()

def test_ambiguous_dispatch_not_retried(tmp_path):
    a=alert(); calls=[]; db=m.local_db(tmp_path/'r.db')
    with httpx.Client(base_url='http://127.0.0.1:8010',transport=httpx.MockTransport(handler(a,calls,fail=True))) as c:
        assert m.review(c,db,a,True)['status']=='DISPATCH_UNCONFIRMED'
        assert m.review(c,db,a,True)['status']=='DISPATCH_UNCONFIRMED'
        assert len(calls)==2
    db.close()

def test_mismatch_no_dispatch(tmp_path):
    a=alert(); calls=[]; db=m.local_db(tmp_path/'r.db')
    with httpx.Client(base_url='http://127.0.0.1:8010',transport=httpx.MockTransport(handler(a,calls,mismatch=True))) as c:
        assert m.review(c,db,a,True)['status']=='EVALUATION_UNCONFIRMED'
        assert len(calls)==1
    db.close()

def test_fresh(tmp_path):
    p=tmp_path/'latest.json';p.write_text(json.dumps(dict(generated_utc=m.stamp(NOW))))
    assert m.fresh(p,NOW)
    assert m.fresh(p,NOW+181) is None
