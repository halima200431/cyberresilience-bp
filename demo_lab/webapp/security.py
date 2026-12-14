"""Explicit local-session and CSRF controls, independent of RESILIX AI tokens."""
from functools import wraps
import hmac
import re
import secrets
import time
from uuid import uuid4
from flask import abort, current_app, g, redirect, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from .telemetry import event


def csrf_token():
    if 'csrf' not in session: session['csrf']=secrets.token_urlsafe(32)
    return session['csrf']


def private(view):
    @wraps(view)
    def guarded(*args,**kwargs):
        if not g.user: return redirect(url_for('bank.login'),code=303)
        return view(*args,**kwargs)
    return guarded


def install(app,store):
    if app.config['TRUST_PROXY']:
        # One dedicated, non-published upstream; Nginx overwrites forwarded fields.
        app.wsgi_app=ProxyFix(app.wsgi_app,x_for=1,x_proto=0,x_host=0,x_port=0,x_prefix=0)

    @app.before_request
    def identify_and_validate():
        supplied=request.headers.get('X-Request-ID','')
        g.request_id=supplied if app.config['TRUST_PROXY'] and re.fullmatch('[a-f0-9]{32}',supplied) else uuid4().hex
        g.user=store.session_user(session.get('sid'))
        if request.method=='POST':
            origin=request.headers.get('Origin')
            if origin and origin.rstrip('/')!=request.host_url.rstrip('/'):
                event('request_refused',reason='origin'); abort(403)
            supplied=request.form.get('csrf_token','')
            expected=session.get('csrf')
            if not isinstance(expected,str) or not hmac.compare_digest(supplied.encode('utf-8'),expected.encode('utf-8')):
                event('request_refused',reason='csrf'); abort(403)

    @app.after_request
    def protect(response):
        response.headers['X-Request-ID']=getattr(g,'request_id',uuid4().hex)
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['Permissions-Policy']='camera=(), microphone=(), geolocation=(), payment=()'
        response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        return response

    app.jinja_env.globals['csrf_token']=csrf_token
