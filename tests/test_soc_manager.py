import json
from pathlib import Path
from app import soc_manager as m


def row(pid,cmd):return {'ProcessId':pid,'CommandLine':cmd}

def test_inventory_exact_modules():
    rows=[row(1,r'python -m demo_lab.sensors.coverage_audit_v2 --interval 30'),row(2,r'python .\ai\proactive_v81\qualified_snapshot.py --allow-snapshot-experiment'),row(3,'python -m app.soc_manager worker rf '+ 'a'*32),row(4,'python -m streamlit run app/main.py --server.port 8518')]
    found,workers,legacy=m.classify(rows)
    assert found['coverage']==[1] and found['v81']==[2] and found['soc']==[4]
    assert not found['rf'] and workers['rf']=={'a'*32} and not legacy

def test_old_capture_is_not_rf_live():
    found,_,legacy=m.classify([row(1,'python -m demo_lab.sensors.rf_network_features_v2'),row(2,'python -m demo_lab.sensors.rf_live'),row(3,'python -m demo_lab.sensors.coverage_audit')])
    assert found['rf']==[2] and legacy==[1,3]

def test_manager_does_not_duplicate_existing_services(monkeypatch,tmp_path):
    monkeypatch.setattr(m,'STATE',tmp_path)
    monkeypatch.setattr(m,'container_states',lambda:{'local':'RUNNING'})
    rows=[row(i,'python -m '+module+' '+' '.join(args)) for i,(module,args,_) in enumerate(m.SERVICES.values())]
    monkeypatch.setattr(m,'process_rows',lambda:rows)
    monkeypatch.setattr(m.subprocess,'Popen',lambda *a,**k: (_ for _ in ()).throw(AssertionError('duplicate')))
    m.start(m.sys.executable,m.sys.executable,True)
    assert not m.classify([row(100,'python -m app.soc_manager status')])[0]['monitor']

def test_status_projection(tmp_path):
    d={'scope':m.SCOPE,'generated_epoch':100,'processes':{k:{'state':'PRESENT','managed_console':True,'secret':'hidden'} for k in m.SERVICES},'containers':{k:'RUNNING' for k in m.CONTAINERS},'legacy_process_present':False}
    path=tmp_path/'soc_manager/latest.json';m.atomic(path,d)
    result=m.read_status(tmp_path,120);assert len(result['processes'])==len(m.SERVICES) and 'hidden' not in json.dumps(result)
    assert m.read_status(tmp_path,161) is None and m.read_status(tmp_path,99) is None
    d['scope']='wrong';m.atomic(path,d);assert m.read_status(tmp_path,120) is None

def test_unknown_inventory(monkeypatch):
    def fail():raise OSError('credential')
    monkeypatch.setattr(m,'process_rows',fail);monkeypatch.setattr(m,'container_states',fail)
    d=m.snapshot();assert all(x['state']=='UNKNOWN' for x in d['processes'].values()) and all(x=='UNKNOWN' for x in d['containers'].values())
    assert 'credential' not in json.dumps(d)

def test_no_start_on_missing_docker(monkeypatch,tmp_path):
    import pytest
    monkeypatch.setattr(m,'STATE',tmp_path);monkeypatch.setattr(m,'container_states',lambda:{'lab':'NOT_RUNNING'})
    with pytest.raises(RuntimeError,match='Docker'):m.start('missing','missing')

def test_stop_only_managed_session(monkeypatch,tmp_path):
    monkeypatch.setattr(m,'STATE',tmp_path);t='a'*32;u='b'*32
    monkeypatch.setattr(m,'process_rows',lambda:[row(1,'python -m app.soc_manager worker rf '+t),row(2,'python -m app.soc_manager worker feed '+u),row(3,'python -m demo_lab.sensors.live_pipeline')])
    m.atomic(tmp_path/'sessions'/t/'service.json',{'service':'rf'})
    m.stop();assert (tmp_path/'sessions'/t/'stop.request').exists();assert not (tmp_path/'sessions'/u/'stop.request').exists()

def test_ui_french_and_palette():
    root=Path(__file__).resolve().parents[1];source=(root/'app/soc_live.py').read_text(encoding='utf-8')
    assert 'Vue d’ensemble' in source and "'Clair'" in source and "'Sombre'" in source and 'palette_css(theme)' in source and 'stAppDeployButton' in source
    assert 'supervision' in source and "'Récent' if live" in source
