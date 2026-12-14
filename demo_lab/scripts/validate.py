"""Real local validation and redacted TXT evidence; leaves the lab running."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback
from .manage import LAB, ROOT, compose, initialize, port
from .observations import export
from .traffic import run

EVIDENCE=ROOT/'docs/evidence/demo_lab'
COMPOSE=['docker','compose','--project-name','resilix-demo-lab','--env-file','demo_lab/.env','-f','demo_lab/docker-compose.yml']
PROTECTED='000a90eeae683176b4de16798a7af352efc66dc5d9016f19069a5857ca868b87'


def secrets_local():
    bootstrap=json.loads((LAB/'runtime/bootstrap.json').read_text(encoding='utf-8'))
    access=json.loads((LAB/'runtime/credentials.json').read_text(encoding='utf-8'))
    return [bootstrap['secret_key']]+[u['password_hash'] for u in bootstrap['users']]+[u['password'] for u in access['users']]


class Recorder:
    def __init__(self):
        EVIDENCE.mkdir(parents=True,exist_ok=True); self.secrets=secrets_local(); self.started=set()
    def clean(self,text):
        for value in self.secrets: text=text.replace(value,'[REDACTED]')
        for value in [str(ROOT),str(ROOT).replace('\\','/'),str(Path.home()),str(Path.home()).replace('\\','/')]:
            text=text.replace(value,'<workspace>' if 'cyberresilience' in value else '<home>')
        return text
    def write(self,file,command,output,code):
        target=EVIDENCE/(file+'.txt'); mode='a' if file in self.started else 'w'; self.started.add(file)
        with target.open(mode,encoding='utf-8') as handle:
            handle.write('Date UTC: '+datetime.now(timezone.utc).isoformat()+'\nCommande: '+command+'\n'+self.clean(output)+'\nCode de sortie: '+str(code)+'\n\n')
        print(file+': exit '+str(code),flush=True)
    def command(self,file,args,timeout=180):
        result=subprocess.run(args,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',timeout=timeout)
        self.write(file,subprocess.list2cmdline(args),result.stdout,result.returncode)
        if result.returncode: raise RuntimeError('Failed command in '+file)
        return result.stdout
    def task(self,file,command,fn):
        try:
            value=fn(); self.write(file,command,json.dumps(value,ensure_ascii=True,indent=2),0); return value
        except Exception:
            self.write(file,command,traceback.format_exc(),1); raise


SNAPSHOT="""import sqlite3,json
from contextlib import closing
with closing(sqlite3.connect('file:/var/lib/resilix/bank.sqlite3?mode=ro',uri=True)) as c:
    accounts=[list(r) for r in c.execute('SELECT a.id,a.balance_cents,COALESCE(SUM(t.amount_cents),0) FROM accounts a LEFT JOIN transactions t ON t.account_id=a.id GROUP BY a.id ORDER BY a.id')]
    assert all(r[1]==r[2] for r in accounts)
    assert not c.execute('PRAGMA foreign_key_check').fetchall()
    assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
    print(json.dumps(dict(accounts=accounts,transactions=c.execute('SELECT COUNT(*) FROM transactions').fetchone()[0],completed=c.execute(\"SELECT COUNT(*) FROM transfer_intents WHERE state='completed'\").fetchone()[0],integrity='ok',foreign_keys='ok')))
"""


def snapshot():
    result=compose('exec','-T','webapp','python','-c',SNAPSHOT,capture_output=True,text=True,encoding='utf-8',timeout=20)
    if result.returncode: raise RuntimeError('Snapshot failed: '+result.stderr)
    return json.loads(result.stdout)


def inspect_services():
    ids=compose('ps','-q','webapp','nginx',capture_output=True,text=True,check=True).stdout.split()
    assert len(ids)==2
    objects=json.loads(subprocess.check_output(['docker','inspect',*ids],text=True,encoding='utf-8'))
    result=[]
    for obj in objects:
        host=obj['HostConfig']; bindings=host['PortBindings'] or {}
        service=obj['Config']['Labels']['com.docker.compose.service']
        assert obj['State']['Running'] and obj['State']['Health']['Status']=='healthy'
        assert obj['Config']['User'] not in ('','root','0') and host['ReadonlyRootfs'] and not host['Privileged']
        assert host['CapDrop']==['ALL'] and host['LogConfig']['Config']=={'max-file':'3','max-size':'5m'}
        assert not any(m.get('Destination')=='/var/run/docker.sock' for m in obj['Mounts'])
        if service=='webapp': assert not bindings
        else: assert bindings=={'8080/tcp':[{'HostIp':'127.0.0.1','HostPort':str(port())}]}
        result.append(dict(service=service,name=obj['Name'],health=obj['State']['Health']['Status'],user=obj['Config']['User'],
                           read_only=host['ReadonlyRootfs'],port_bindings=bindings,memory_limit_bytes=host['Memory'],nano_cpus=host['NanoCpus'],
                           pids_limit=host['PidsLimit'],log_rotation=host['LogConfig'],mounts=[{'type':m['Type'],'destination':m['Destination'],'rw':m['RW']} for m in obj['Mounts']]))
    network=json.loads(subprocess.check_output(['docker','network','inspect','resilix-demo-lab_bank_internal'],text=True))[0]
    assert network['Internal'] and len(network['Containers'])==2
    return dict(services=result,network=dict(name=network['Name'],internal=network['Internal'],containers=len(network['Containers'])))


def main():
    initialize(); rec=Recorder()
    rec.command('01_environment',['git','branch','--show-current'])
    assert subprocess.check_output(['git','branch','--show-current'],text=True).strip()=='feature/resilix-demo-lab'
    rec.command('01_environment',['git','log','-3','--oneline'])
    rec.command('01_environment',['git','status','--short'])
    rec.command('01_environment',['docker','version','--format','{{json .}}'])
    rec.command('01_environment',['docker','compose','version'])
    rec.task('01_environment','Python shutil.disk_usage(workspace)',lambda:dict(zip(('total_bytes','used_bytes','free_bytes'),shutil.disk_usage(ROOT))))
    rec.command('02_docker_build',COMPOSE+['config','--quiet'])
    rec.command('02_docker_build',COMPOSE+['build','webapp','nginx'])
    rec.command('03_services_health',COMPOSE+['up','-d','--wait','--wait-timeout','100','webapp','nginx'])
    rec.task('03_services_health','docker inspect own services + docker network inspect own internal network (selected fields)',inspect_services)
    rec.command('04_functional_tests',COMPOSE+['--profile','validation','run','--build','--rm','--no-deps','tests'],timeout=600)
    before=rec.task('07_sqlite_persistence','compose exec -T webapp python -c <read-only SQLite snapshot; see validate.SNAPSHOT>',snapshot)
    result,sensitive=run(); rec.secrets.extend(sensitive)
    rec.write('05_http_validation','python -m demo_lab.scripts.traffic (called in-process; 40 request hard cap)',json.dumps(result,ensure_ascii=True,indent=2),0)
    after=rec.task('07_sqlite_persistence','compose exec -T webapp python -c <read-only SQLite snapshot after normal transfer>',snapshot)
    def delta():
        assert after['transactions']==before['transactions']+2 and after['completed']==before['completed']+1
        for old,new in zip(before['accounts'],after['accounts']):
            assert new[1]-old[1]==({11:-100,12:100}.get(old[0],0))
        return dict(transfer_cents=100,ledger_rows_added=2,completed_transfers_added=1,duplicate_confirmation_added_zero=True)
    rec.task('07_sqlite_persistence','Compare exact cents, ledger and duplicate-confirmation invariants',delta)
    rec.command('07_sqlite_persistence',COMPOSE+['restart','webapp','nginx'])
    rec.command('07_sqlite_persistence',COMPOSE+['up','-d','--wait','--wait-timeout','100','webapp','nginx'])
    def persisted():
        restarted=snapshot(); assert restarted==after
        return dict(before_restart=after,after_restart=restarted,identical=True)
    rec.task('07_sqlite_persistence','Compare SQLite snapshot after real restart and non-destructive worker initialization',persisted)
    def logging():
        time.sleep(1)
        rows,diagnostics=export(); http=rows['http_access']; app=rows['application']
        raw=json.dumps(rows)+'\n'+'\n'.join(diagnostics)
        assert all(secret not in raw for secret in rec.secrets if secret)
        assert http and app and all(r['simulation'] for group in rows.values() for r in group)
        http_ids={r['request_id'] for r in http}
        correlated=[r for r in app if r['request_id'] in http_ids]
        assert any(r['event']=='transfer_accepted' for r in correlated)
        assert any(r['event']=='transfer_replayed' for r in correlated)
        assert all('?' not in r['path'] and isinstance(r['duration_s'],(int,float)) and isinstance(r['response_bytes'],int) for r in http)
        assert all(r['timestamp'].endswith(('Z','+00:00')) for group in rows.values() for r in group)
        assert not diagnostics, 'Unexpected error diagnostics: inspect the ignored local export'
        return dict(http_rows=len(http),application_rows=len(app),correlated_application_rows=len(correlated),diagnostic_lines=len(diagnostics),
                    secrets_checked_absent=True,query_strings_absent=True,events=sorted({r['event'] for r in app}),
                    http_example=next(r for r in http if r['path']=='/accounts/{account_id}'),
                    application_example=next(r for r in app if r['event']=='transfer_accepted'))
    rec.task('06_logging_validation','compose logs --no-color --no-log-prefix --tail 2000 nginx/webapp; parse JSON, check correlation and known secret absence',logging)
    ids=compose('ps','-q','webapp','nginx',capture_output=True,text=True,check=True).stdout.split()
    rec.command('08_resource_usage',['docker','stats','--no-stream','--format','{{json .}}',*ids])
    rec.command('08_resource_usage',['docker','image','inspect','resilix-bank-web:local','resilix-bank-proxy:local','--format','{{.RepoTags}} bytes={{.Size}}'])
    rec.task('08_resource_usage','Python shutil.disk_usage(workspace)',lambda:dict(zip(('total_bytes','used_bytes','free_bytes'),shutil.disk_usage(ROOT))))
    def final():
        digest=hashlib.sha256((ROOT/'models/random_forest.joblib').read_bytes()).hexdigest()
        assert digest==PROTECTED
        return dict(services=inspect_services(),protected_model_sha256=digest,model_unchanged=True,url=f'http://localhost:{port()}',
                    http_requests=result['request_count'],docker_test_suite_passed=True,persistence_passed=True,logs_passed=True)
    rec.task('09_final_validation','Check healthy services, scope and protected model digest',final)
    rec.command('09_final_validation',['git','diff','--check'])
    print('Validation complete. Services left running; evidence in docs/evidence/demo_lab.',flush=True)


if __name__=='__main__': main()
