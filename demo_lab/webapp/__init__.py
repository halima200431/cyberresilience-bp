"""Flask factory for fictional banking and legitimate laboratory observations."""
from datetime import timedelta
import json
import os
from pathlib import Path
import secrets
from flask import Flask, g, render_template, request
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.security import generate_password_hash
from .store import BankError, Store
from .security import install
from .telemetry import event


def bootstrap_file(path):
    try:
        data=json.loads(Path(path).read_text(encoding='utf-8-sig'))
        if set(data)!={'schema_version','secret_key','users'} or data['schema_version']!=1 or len(data['secret_key'])<40:
            raise ValueError
        users=data['users']
        if not 2<=len(users)<=10 or len({u['username'] for u in users})!=len(users): raise ValueError
        for u in users:
            if set(u)!={'username','password_hash','display_name','email'}: raise ValueError
            if not u['username'].startswith('demo.') or not u['email'].endswith('.invalid') or not u['password_hash'].startswith('pbkdf2:sha256:1000000$'):
                raise ValueError
        return data
    except (OSError,ValueError,TypeError,KeyError):
        raise RuntimeError('Missing or invalid laboratory bootstrap; run the local init command') from None


def create_app(config=None):
    app=Flask(__name__)
    app.config.update(BOOTSTRAP_FILE=os.getenv('BANK_BOOTSTRAP_FILE','/run/secrets/bank_bootstrap'),
        DATABASE=os.getenv('BANK_DATABASE','/var/lib/resilix/bank.sqlite3'),TRUST_PROXY=os.getenv('BANK_TRUST_PROXY','false')=='true',
        DEBUG=False,TESTING=False,MAX_CONTENT_LENGTH=32768,MAX_FORM_MEMORY_SIZE=32768,MAX_FORM_PARTS=16,
        SESSION_COOKIE_NAME='resilix_bank_session',SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',
        SESSION_COOKIE_SECURE=False,PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),SESSION_REFRESH_EACH_REQUEST=False,
        TRUSTED_HOSTS=['localhost','127.0.0.1'],LOG_SINK=None)
    if config: app.config.update(config)
    data=app.config.get('BOOTSTRAP') or bootstrap_file(app.config['BOOTSTRAP_FILE'])
    app.secret_key=data['secret_key']
    store=Store(app.config['DATABASE']); store.initialize(data['users']); app.extensions['bank_store']=store
    app.config['DUMMY_HASH']=generate_password_hash(secrets.token_urlsafe(32),method='pbkdf2:sha256:1000000')
    install(app,store)
    from .views import bank
    app.register_blueprint(bank)

    @app.template_filter('money')
    def money(amount):
        sign='−' if amount<0 else ''
        amount=abs(amount)
        return sign+format(amount//100,',').replace(',','\u202f')+','+f'{amount%100:02d}'

    @app.template_filter('day')
    def day(value): return value[8:10]+'.'+value[5:7]+'.'+value[:4]

    @app.context_processor
    def context():
        return {'user':getattr(g,'user',None),'active':request.endpoint or '',
                'simulation_notice':'RESILIX BANK — Environnement académique de simulation. Aucune opération bancaire réelle.'}

    @app.errorhandler(BankError)
    def bank_error(exc):
        event('transfer_refused' if request.endpoint and 'transfer' in request.endpoint else 'request_refused',reason=exc.code)
        return render_template('error.html',code=exc.status,message=message(exc.code)),exc.status

    @app.errorhandler(HTTPException)
    def http_error(exc):
        event('http_error',reason='http_'+str(exc.code))
        if isinstance(exc,SecurityError):
            # Host validation runs before Flask can create a URL adapter.
            return ('<!doctype html><html lang="fr"><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width,initial-scale=1">'
                    '<title>Demande indisponible · RESILIX BANK</title>'
                    '<link rel="stylesheet" href="/static/css/bank.css">'
                    '<main class="error-page"><h1>RESILIX BANK</h1><h2>400 · Demande indisponible</h2>'
                    '<p>La demande ne peut pas être traitée.</p>'
                    '<p>RESILIX BANK — Environnement académique de simulation. Aucune opération bancaire réelle.</p></main></html>'),400
        return render_template('error.html',code=exc.code,message=message('http_'+str(exc.code))),exc.code

    @app.errorhandler(Exception)
    def internal_error(exc):
        event('application_error',reason=type(exc).__name__)
        return render_template('error.html',code=500,message='Le service rencontre une difficulté temporaire. Réessayez dans un instant.'),500

    with app.app_context(): event('service_started')
    return app


def message(code):
    return {
        'invalid_amount':'Saisissez un montant positif, avec deux décimales au maximum, inférieur ou égal à 100 000 MAD.',
        'insufficient_funds':'Le solde disponible ne permet pas ce virement fictif.',
        'same_account':'Choisissez un bénéficiaire différent du compte source.',
        'expired':'Cette demande a expiré. Préparez un nouveau virement.',
        'conflict':'Cette demande a déjà été utilisée avec des informations différentes.',
        'not_found':'Cette page ou cette ressource est indisponible.',
        'http_400':'La demande ne peut pas être traitée. Vérifiez les informations saisies.',
        'http_403':'Cette demande ne peut pas être autorisée. Revenez à la page et réessayez.',
        'http_404':'La page que vous recherchez est indisponible.',
        'http_405':'Cette action n’est pas disponible avec cette méthode.',
        'http_413':'La demande dépasse la taille autorisée.',
        'http_429':'Veuillez patienter quelques instants avant de réessayer.',
    }.get(code,'La demande ne peut pas être traitée. Vérifiez les informations saisies.')
