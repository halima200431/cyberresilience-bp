"""Local orchestration with the Python standard library; no global installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess

LAB=Path(__file__).resolve().parents[1]
ROOT=LAB.parent
RESERVED={8000,8010,8088,8089,8181,8501,5678}


def compose(*args,**kwargs):
    return subprocess.run(['docker','compose','--project-name','resilix-demo-lab','--env-file',str(LAB/'.env'),
                           '-f',str(LAB/'docker-compose.yml'),*map(str,args)],cwd=LAB,**kwargs)


def port():
    values=dict(line.split('=',1) for line in (LAB/'.env').read_text(encoding='utf-8').splitlines() if line and not line.startswith('#'))
    value=int(values['BANK_HTTP_PORT'])
    if not 1024<=value<=65535 or value in RESERVED: raise RuntimeError('Invalid laboratory port')
    return value


def initialize(requested_port=8080):
    runtime=LAB/'runtime'; runtime.mkdir(exist_ok=True)
    bootstrap=runtime/'bootstrap.json'; credentials=runtime/'credentials.json'
    if bootstrap.exists()!=credentials.exists(): raise RuntimeError('Partial initialization: preserve existing files and inspect locally')
    if not bootstrap.exists():
        users=[]; access=[]
        for username,name,email in [('demo.client','Alex Démo','alex@resilix.invalid'),('demo.second','Sam Démo','sam@resilix.invalid')]:
            password=secrets.token_urlsafe(20); salt=secrets.token_hex(16)
            encoded=hashlib.pbkdf2_hmac('sha256',password.encode(),salt.encode(),1_000_000).hex()
            users.append(dict(username=username,display_name=name,email=email,password_hash='pbkdf2:sha256:1000000$'+salt+'$'+encoded))
            access.append(dict(username=username,password=password))
        data=dict(schema_version=1,secret_key=secrets.token_urlsafe(48),users=users)
        for path,value in [(bootstrap,data),(credentials,dict(users=access))]:
            with path.open('x',encoding='utf-8') as handle: json.dump(value,handle,ensure_ascii=True,indent=2)
            if os.name!='nt': path.chmod(0o600)
        print('Fictional access created locally in demo_lab/runtime/credentials.json (not displayed).')
    else: print('Existing bootstrap and access preserved; no reset.')
    env=LAB/'.env'
    if not env.exists():
        candidates=[requested_port]+[p for p in range(8081,8090) if p not in RESERVED and p!=requested_port]
        for candidate in candidates:
            if candidate in RESERVED or not 1024<=candidate<=65535: continue
            with socket.socket() as sock:
                try: sock.bind(('127.0.0.1',candidate))
                except OSError: continue
                env.write_text(f'BANK_HTTP_PORT={candidate}\n',encoding='ascii'); break
        else: raise RuntimeError('No free laboratory port found')
    print(f'Laboratory URL: http://localhost:{port()}')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['init','start','stop','status','test','export'])
    parser.add_argument('--port',type=int,default=8080)
    args=parser.parse_args()
    if args.command in ('init','start'): initialize(args.port)
    if args.command=='start': return compose('up','-d','--build','--wait','--wait-timeout','100','webapp','nginx').returncode
    if args.command=='stop': return compose('stop','nginx','webapp').returncode
    if args.command=='status': return compose('ps').returncode
    if args.command=='test': return compose('--profile','validation','run','--build','--rm','--no-deps','tests').returncode
    if args.command=='export':
        from .observations import export
        export()
    return 0


if __name__=='__main__': raise SystemExit(main())
