from collections import Counter
from datetime import datetime, timezone
import gzip
import json
import os
import subprocess
import sys

import pytest

from demo_lab.sensors import coverage_audit_v2 as audit
from test_coverage_audit_v2 import T


def item(source, t, marker):
    if source=='suricata':
        row=dict(timestamp=t,event_type='stats',stats={},marker=marker)
    else:
        row=dict(timestamp=t,rule={'description':'Fixture'},marker=marker)
    return (json.dumps(row)+'\n').encode()


@pytest.fixture(params=['suricata','wazuh'])
def setup(request,tmp_path,monkeypatch):
    source=request.param
    root=tmp_path/source
    root.mkdir()
    path=root/('eve.json' if source=='suricata' else 'alerts.json')
    path.touch()
    if source=='wazuh':
        def payload(previous,lo):
            meta={}
            for k,v in previous.items():
                if k=='alerts.json':
                    meta[k]={x:v[x] for x in ('identity','offset','sha256')}
                elif v['lo']<=lo:
                    meta[k]={'stamp':v['stamp']}
            return subprocess.run([sys.executable,'-I','-c',audit.WAZUH_AUDIT_SCRIPT,str(root),
                                   str(audit.native.MAX_FILE)],input=json.dumps(meta).encode(),
                                  capture_output=True,check=True).stdout
        monkeypatch.setattr(audit,'wazuh_audit_payload',payload)
    return source,path


def poll(setup,previous=None):
    s,p=setup
    state={}
    result=audit.native_rows(s,T-60,T+30,{},p.parent.parent,previous,state)
    return result,state


def test_prefix_append_late_and_partial(setup):
    source,path=setup
    first=item(source,T,1)
    late=item(source,T-20,2)
    path.write_bytes(item(source,T-3600,0)+first)
    (rows,issues,count,diag),state=poll(setup)
    assert len(rows)==1 and count==2 and not issues
    (same,issues,_,diag),state=poll(setup,state)
    assert rows==same and not issues and diag['newly_parsed_records']==0
    with path.open('ab') as stream:
        stream.write(late[:-1])
    (_,issues,_,diag),state=poll(setup,state)
    assert issues['partial_line']==1 and diag['newly_parsed_records']==0
    with path.open('ab') as stream:
        stream.write(b'\n')
    (new,issues,count,diag),state=poll(setup,state)
    assert rows.keys()<new.keys() and not issues and count==3 and diag['newly_parsed_records']==1


@pytest.mark.parametrize('change',['rewrite','truncate','replace','rotation'])
def test_mutation_never_replays_old_observations(setup,change):
    source,path=setup
    path.write_bytes(item(source,T,1)+item(source,T,2))
    (before,_,_,_),state=poll(setup)
    stamp=path.stat()
    if change=='rewrite':
        original_size=path.stat().st_size
        path.write_bytes(item(source,T,3)+item(source,T,2))
        assert path.stat().st_size==original_size
        os.utime(path,ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
    elif change=='truncate':
        path.write_bytes(item(source,T,2))
    else:
        old=path.with_suffix('.rotated')
        path.rename(old)
        path.write_bytes(item(source,T,2))
    (after,issues,_,diag),_=poll(setup,state)
    assert not issues and before.keys()-after.keys() and diag['files_reparsed']==1
    common=dict(lo=T-60,hi=T+30,usable=True,generation='same')
    prior=dict(common,records=before,read_started=T,read_finished=T+1)
    current=dict(common,records=after,read_started=T+2,read_finished=T+3)
    assert audit.compare(prior,current)['state']=='DISCONTINUITY'
    assert audit.compare(prior,dict(current,generation='new'))['state']=='GENERATION_CHANGED'


def test_cold_invalid_cache_and_duplicates(setup):
    source,path=setup
    path.write_bytes(item(source,T,1)*2)
    result,state=poll(setup,'corrupt')
    rows,issues,count,_=result
    assert len(rows)==1 and count==2
    assert issues==({} if source=='suricata' else {'duplicate_native_identity':1})
    assert poll(setup)[0][:3]==result[:3]
    assert poll(setup,state)[0][:3]==result[:3]
    if source=='suricata':
        legacy=audit.native_rows(source,T-60,T+30,{},path.parent.parent)
        assert legacy[:3]==result[:3]


def test_wazuh_gzip_archives_and_hardlink_alias(setup):
    source,path=setup
    if source!='wazuh':
        pytest.skip('Wazuh only')
    path.write_bytes(item(source,T,1))
    folder=path.parent/'2026'/'Dec'
    folder.mkdir(parents=True)
    alias=folder/'ossec-alerts-19.json'
    alias.hardlink_to(path)
    archived=folder/'ossec-alerts-18.json.gz'
    archived.write_bytes(gzip.compress(item(source,T-1,2)+item(source,T-3600,3)))
    (rows,issues,_,_),state=poll(setup)
    assert len(rows)==2 and not issues
    (warm,issues,_,diag),state=poll(setup,state)
    assert warm==rows and not issues and diag['newly_parsed_records']==0
    archived.unlink()
    (missing,issues,_,_),_=poll(setup,state)
    assert len(missing)==1 and issues['wazuh_archive_missing']==1


def test_wazuh_archive_failure_blocks(setup):
    source,path=setup
    if source!='wazuh':
        pytest.skip('Wazuh only')
    path.write_bytes(item(source,T,1))
    folder=path.parent/'2026'/'Dec'
    folder.mkdir(parents=True)
    (folder/'ossec-alerts-18.json.gz').write_bytes(b'bad archive')
    (rows,issues,_,_),_=poll(setup)
    assert len(rows)==1 and issues['wazuh_file_unverified']==1

def test_wazuh_plain_to_gzip_keeps_exact_observations(setup):
    source,path=setup
    if source!='wazuh':
        pytest.skip('Wazuh only')
    path.write_bytes(item(source,T,1))
    folder=path.parent/'2026'/'Dec'
    folder.mkdir(parents=True)
    archive=folder/'ossec-alerts-18.json'
    archive.write_bytes(item(source,T-1,2))
    (prior,issues,_,_),state=poll(setup)
    assert len(prior)==2 and not issues
    archive.with_suffix('.json.gz').write_bytes(gzip.compress(archive.read_bytes()))
    archive.unlink()
    (current,issues,_,_),_=poll(setup,state)
    assert current==prior and not issues

def test_suricata_append_during_read_keeps_fixed_verified_prefix(setup, monkeypatch):
    source,path=setup
    if source!='suricata':
        pytest.skip('Suricata only')
    path.write_bytes(item(source,T,1))
    old=audit.snapshot_delta
    calls=[]
    def append_after_read(*args):
        value=old(*args)
        if not calls:
            calls.append(True)
            with path.open('ab') as stream:
                stream.write(item(source,T,2))
        return value
    monkeypatch.setattr(audit,'snapshot_delta',append_after_read)
    (rows,issues,_,_),state=poll(setup)
    assert len(rows)==1 and not issues
    (updated,issues,_,_),_=poll(setup,state)
    assert rows.keys()<updated.keys() and not issues
