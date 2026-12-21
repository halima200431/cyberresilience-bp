"""Launch only the local API and SOC UI, clean up only our child processes."""
import argparse
import getpass
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import httpx
from dotenv import load_dotenv
ROOT=Path(__file__).resolve().parents[1]

def free(port):
    with socket.socket() as s:
        s.bind(('127.0.0.1',port))

def main():
    p=argparse.ArgumentParser();p.add_argument('--api-port',type=int,default=8010);p.add_argument('--ui-port',type=int,default=8518);a=p.parse_args()
    if not 1024<=a.api_port<=65535 or not 1024<=a.ui_port<=65535 or a.api_port==a.ui_port:p.error('ports invalides')
    missing=[name for name in ('streamlit','uvicorn','fastapi','httpx','pandas','plotly','dotenv','joblib','sklearn','jsonschema') if importlib.util.find_spec(name) is None]
    if missing:raise SystemExit('Dependances manquantes dans le Python backend : '+', '.join(missing))
    if not (ROOT/'grc/services.csv').is_file():raise SystemExit('Catalogue grc/services.csv absent ; restaurer le fichier original du depot, ne pas inventer les donnees.')
    load_dotenv(ROOT/'.env',override=False)
    if not os.getenv('API_TOKEN','').strip():os.environ['API_TOKEN']=getpass.getpass('API_TOKEN existant (saisie masquee) : ')
    if not os.environ['API_TOKEN'].strip():raise SystemExit('API_TOKEN requis')
    # Never print environment or token. Do not modify the existing database path.
    os.environ['RESILIX_API_URL']=f'http://127.0.0.1:{a.api_port}'
    os.environ.setdefault('SIMULATION_MODE','true')
    os.environ.setdefault('RESILIX_PRIORITY_ENGINE','opa-cli')
    if os.environ['SIMULATION_MODE'].lower()!='true':raise SystemExit('Simulation locale uniquement')
    if hashlib.sha256((ROOT/'models/random_forest.joblib').read_bytes()).hexdigest()!='000a90eeae683176b4de16798a7af352efc66dc5d9016f19069a5857ca868b87':raise SystemExit('Modele RF different du modele gele')
    try:free(a.api_port);free(a.ui_port);free(5173)
    except OSError:raise SystemExit('Port occupe: arreter uniquement une ancienne instance FastAPI/Streamlit, puis relancer.')
    children=[]
    try:
        api=subprocess.Popen([sys.executable,'-m','uvicorn','api.soc_live_main:app','--host','127.0.0.1','--port',str(a.api_port)],cwd=ROOT);children.append(api)
        with httpx.Client(base_url=os.environ['RESILIX_API_URL'],trust_env=False,timeout=3,follow_redirects=False) as c:
            for _ in range(60):
                if api.poll() is not None:raise RuntimeError('FastAPI stopped; inspect terminal')
                try:
                    r=c.get('/api/v1/live/overview',headers={'Authorization':'Bearer '+os.environ['API_TOKEN']})
                    if r.status_code==200 and r.json().get('scope')=='LOCAL_BANK_SOC_READ_ONLY':break
                except (httpx.HTTPError,ValueError):pass
                time.sleep(1)
            else:raise RuntimeError('FastAPI not confirmed')
        print(f'SOC local : http://127.0.0.1:{a.ui_port} — Ctrl+C arrete seulement les deux services lances.',flush=True)
        if (ROOT/'frontend/dist/index.html').is_file():
            children.append(subprocess.Popen([sys.executable,'-m','uvicorn','frontend_gateway.main:app','--host','127.0.0.1','--port','5173'],cwd=ROOT))
        ui=subprocess.Popen([sys.executable,'-m','streamlit','run','app/soc_live.py','--server.address=127.0.0.1','--server.port='+str(a.ui_port),'--server.headless=true'],cwd=ROOT);children.append(ui)
        while all(c.poll() is None for c in children):time.sleep(1)
        raise RuntimeError('API ou interface arretee; consulter le terminal')
    except KeyboardInterrupt:return 0
    finally:
        for c in reversed(children):
            if c.poll() is None:c.terminate()
        for c in reversed(children):
            try:c.wait(timeout=8)
            except subprocess.TimeoutExpired:c.kill();c.wait()
if __name__=='__main__':raise SystemExit(main())
