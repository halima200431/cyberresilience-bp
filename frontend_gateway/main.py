"""Loopback-only BFF: fixed read routes, server-side service token, no operation dispatch."""
import csv
from api.reviewer_auth import ReviewerAuth
from fastapi.exceptions import RequestValidationError
from frontend_gateway.workflow import register
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import quote

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response, Depends, Query
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from app.integration import Client, APIError, continuity
from app.reporting import collect
from app.report_pdf import pdf_bytes

ROOT = Path(__file__).resolve().parents[1]
COOKIE = 'resilix_studio_session'
TTL = 3600
ID = re.compile(r'[A-Za-z0-9_.:-]{1,160}\Z')
READS = {
    'live': ('/api/v1/live/overview', {}),
    'alerts': ('/api/v1/alerts', {}),
    'incidents': ('/api/v1/dashboard/incidents', {'limit': 100, 'offset': 0}),
    'detections': ('/api/v1/dashboard/detections', {'limit': 100, 'offset': 0}),
    'surveillance': ('/api/v1/surveillance', {'limit': 100, 'offset': 0}),
    'health': ('/health', {}),
}
class Login(BaseModel):
    username: str = Field(min_length=1,max_length=100)
    password: str = Field(min_length=1, max_length=4096)

class Exercise(BaseModel):
    rto_minutes: float = Field(gt=0, le=10080)
    detection_ai: float = Field(ge=0, le=604800)
    detection_rules: float = Field(ge=0, le=604800)
    phase_after_start: float = Field(ge=0, le=604800)
    downstream: float = Field(ge=0, le=604800)
    recovery: float = Field(ge=0, le=604800)

def create_app(client=None, token=None):
    load_dotenv(ROOT / '.env', override=False)
    token = token if token is not None else os.getenv('API_TOKEN', '')
    api_url = os.getenv('RESILIX_API_URL', 'http://127.0.0.1:8010')
    app = FastAPI(title='RESILIX Studio local gateway', docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1', 'localhost'])
    sessions = {}
    accounts = {}
    reviewer = ReviewerAuth()
    @app.exception_handler(RequestValidationError)
    async def invalid(request,exc):
        return JSONResponse({'detail':'Formulaire invalide'},status_code=422)
    lock = threading.Lock()
    failures = []
    def backend():
        if client is not None:
            return client
        try:
            return Client(api_url, token)
        except ValueError:
            raise HTTPException(503, 'Configuration API locale manquante ou invalide') from None
    def auth(request: Request):
        sid = request.cookies.get(COOKIE, '')
        with lock:
            if not sid or sessions.get(sid, 0) <= time.monotonic():
                raise HTTPException(401, 'Session locale requise ou expirée')
        return sid
    def same_origin(request: Request):
        origin = request.headers.get('origin')
        host = request.headers.get('host', '')
        if origin not in (f'http://{host}', f'https://{host}') or request.headers.get('sec-fetch-site') == 'cross-site':
            raise HTTPException(403, 'Origine refusée')
    def read(path, **params):
        try:
            return backend().get(path, **params)
        except (APIError, ValueError):
            raise HTTPException(502, 'Lecture API non confirmée. Vérifiez FastAPI et sa configuration.') from None
    def list_read(path, **params):
        result = read(path, **params)
        if not isinstance(result, list):
            raise HTTPException(502, 'Format de lecture inattendu')
        return [x for x in result if isinstance(x, dict)]
    def valid_id(value):
        if not ID.fullmatch(value) or value in ('.', '..'):
            raise HTTPException(400, 'Identifiant invalide')
        return quote(value, safe='')
    @app.middleware('http')
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Frame-Options'] = 'DENY'
        if request.url.path.startswith('/studio-api/'):
            response.headers['Cache-Control'] = 'no-store'
        return response
    @app.get('/studio-api/session')
    def session(request: Request):
        try: auth(request); return {'authenticated': True}
        except HTTPException: return {'authenticated': False}
    @app.post('/studio-api/login', dependencies=[Depends(same_origin)])
    def login(body: Login, response: Response):
        now = time.monotonic()
        if not token:
            raise HTTPException(503, 'API_TOKEN absent du .env racine')
        with lock:
            failures[:] = [t for t in failures if now-t < 60]
            if len(failures) >= 8:
                raise HTTPException(429, 'Trop de tentatives locales. Réessayez plus tard.')
            if not reviewer.authenticate(body.username,body.password):
                failures.append(now)
                raise HTTPException(401, 'Accès refusé')
            for sid in list(sessions):
                if sessions[sid] <= now: sessions.pop(sid)
            if len(sessions) >= 32: sessions.pop(next(iter(sessions)))
            sid = secrets.token_urlsafe(32)
            accounts[sid] = body.username
            sessions[sid] = now + TTL
            for expired in set(accounts)-set(sessions):
                accounts.pop(expired,None)
        response.set_cookie(COOKIE, sid, httponly=True, samesite='strict', max_age=TTL, path='/', secure=False)
        return {'authenticated': True}
    @app.post('/studio-api/logout', dependencies=[Depends(same_origin)])
    def logout(response: Response, request: Request):
        with lock: sessions.pop(request.cookies.get(COOKIE, ''), None)
        response.delete_cookie(COOKIE, path='/')
        return {'authenticated': False}
    @app.get('/studio-api/read/{name}', dependencies=[Depends(auth)])
    def read_named(name: str, offset: int = Query(0, ge=0, le=100000)):
        if name not in READS: raise HTTPException(404, 'Lecture inconnue')
        path, params = READS[name]
        params = dict(params)
        if 'offset' in params: params['offset'] = offset
        result = read(path, **params)
        if name == 'alerts' and isinstance(result, list): return result[offset:offset+100]
        return result
    @app.get('/studio-api/incidents/{iid}/{kind}', dependencies=[Depends(auth)])
    def incident_detail(iid: str, kind: str):
        iid = valid_id(iid)
        if kind == 'evaluation': path = '/api/v1/dashboard/incidents/'+iid+'/evaluation'
        elif kind == 'status': path = '/api/v1/incidents/'+iid+'/status'
        elif kind == 'detail': path = '/api/v1/incidents/'+iid
        else: raise HTTPException(404, 'Vue inconnue')
        return read(path)
    @app.get('/studio-api/catalog', dependencies=[Depends(auth)])
    def catalog():
        result = {}
        for name in ('assets','services','bia','risk_register','compliance_matrix'):
            try:
                with (ROOT/'grc'/f'{name}.csv').open(encoding='utf-8-sig', newline='') as f:
                    result[name] = list(csv.DictReader(f))[:1000]
            except (OSError, ValueError, csv.Error): result[name] = None
        return result
    @app.get('/studio-api/science', dependencies=[Depends(auth)])
    def science():
        try:
            d = json.loads((ROOT/'ai/proactive_v81/evidence/test_report.json').read_text(encoding='utf-8'))
            rf = json.loads((ROOT/'docs/validation2026/ddos.json').read_text(encoding='utf-8'))
            metrics = []
            for name, row in d['methods'].items():
                m = row['metrics']; t = row.get('timing', {})
                metrics.append({'model':name, **{k:m.get(k) for k in ('precision','recall','f1','tp','tn','fp','fn','workload','mttd_seconds')}, 'paired_mttd':t.get('paired_ai_mttd')})
            r = rf['methods']['RF E0']
            return {'scope':'HISTORICAL_REUSED_TEST', 'v81':metrics, 'timing':d['methods']['ai']['timing'], 'rf':{k:r.get(k) for k in ('TN','FP','FN','TP','precision','rappel','F1','accuracy')}, 'rf_test':rf['test']}
        except (OSError, ValueError, KeyError, TypeError): raise HTTPException(503, 'Archives scientifiques indisponibles') from None
    @app.post('/studio-api/continuity', dependencies=[Depends(auth), Depends(same_origin)])
    def simulate(body: Exercise):
        try: return {'scope':'SIMULATION_ONLY','results':continuity(**body.model_dump())}
        except ValueError: raise HTTPException(422, 'Hypothèses invalides') from None
    def dossier(kind, ident):
        valid_id(ident)
        if kind not in ('incident','alert'): raise HTTPException(400, 'Type de dossier invalide')
        alerts = list_read('/api/v1/alerts')
        # Explicit selected ID, not a search through a possibly truncated UI page.
        if kind == 'incident':
            selected = read('/api/v1/incidents/'+valid_id(ident))
            page = [selected]
        else:
            selected = read('/api/v1/alerts/'+valid_id(ident))
            page = list_read('/api/v1/dashboard/incidents',limit=1000,offset=0)
        try:
            return collect(backend(),kind=kind,selected=selected,alerts=alerts,incident_page=page,evaluations={},error_types=(APIError,ValueError))
        except (ValueError, TypeError, KeyError): raise HTTPException(502,'Corrélation du dossier non confirmée') from None
    @app.get('/studio-api/report/{kind}/{ident}', dependencies=[Depends(auth)])
    def report(kind: str, ident: str):
        return dossier(kind, ident)
    @app.get('/studio-api/report/{kind}/{ident}/pdf', dependencies=[Depends(auth)])
    def pdf(kind: str, ident: str):
        try: data = pdf_bytes(dossier(kind,ident))
        except ImportError: raise HTTPException(503,'Installer requirements-reports.txt') from None
        return Response(data,media_type='application/pdf',headers={'Content-Disposition':'attachment; filename="RESILIX_Rapport.pdf"'})
    register(app,backend,auth,same_origin,valid_id,accounts)
    dist = ROOT/'frontend/dist'
    if (dist/'index.html').is_file():
        app.mount('/', StaticFiles(directory=dist,html=True), name='frontend')
    return app

app = create_app()
