"""Public and private journeys. All account and beneficiary access is owner-scoped."""
import hashlib
import hmac
import secrets
import time
from flask import Blueprint, abort, current_app, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash
from .store import BankError, cents
from .security import private
from .telemetry import event

bank=Blueprint('bank',__name__)


def store(): return current_app.extensions['bank_store']


def integer(value):
    try:
        if not value or not value.isascii() or not value.isdecimal(): raise ValueError
        return int(value)
    except (ValueError,TypeError,AttributeError): raise BankError('invalid_request') from None


@bank.get('/')
def home(): return render_template('home.html')


@bank.route('/login',methods=['GET','POST'])
def login():
    if g.user: return redirect(url_for('bank.dashboard'),code=303)
    if request.method=='POST':
        username=request.form.get('username','').strip().lower()
        password=request.form.get('password','')
        if len(username)>80 or len(password)>256: abort(400)
        def bucket(value): return hmac.new(current_app.secret_key.encode(),value.encode(),hashlib.sha256).hexdigest()
        if not store().login_slot([(bucket('ip:'+str(request.remote_addr)),20),(bucket('user:'+username),5)]):
            event('login_refused',reason='rate_limit'); abort(429)
        user=store().user_by_name(username)
        valid=check_password_hash(user['password_hash'] if user else current_app.config['DUMMY_HASH'],password)
        if not user or not valid:
            event('login_refused',reason='credentials')
            return render_template('login.html',login_error=True),401
        session.clear(); sid=secrets.token_urlsafe(32)
        session['sid']=sid; session['csrf']=secrets.token_urlsafe(32); session.permanent=True
        store().login(user['id'],sid,int(time.time())+1200)
        g.user=user; event('login_succeeded')
        return redirect(url_for('bank.dashboard'),code=303)
    return render_template('login.html',login_error=False)


@bank.post('/logout')
@private
def logout():
    store().logout(session['sid']); event('logout_succeeded'); session.clear()
    return redirect(url_for('bank.home'),code=303)


@bank.get('/dashboard')
@private
def dashboard():
    accounts=store().accounts(g.user['id'])
    rows,total=store().transactions(g.user['id'],per_page=5)
    spending=store().spending(g.user['id']); maximum=max((r['total'] for r in spending),default=1)
    event('dashboard_viewed')
    return render_template('dashboard.html',accounts=accounts,total_balance=sum(a['balance_cents'] for a in accounts),
                           transactions=rows,spending=spending[:5],maximum=maximum)


@bank.get('/accounts')
@private
def accounts():
    event('accounts_viewed')
    return render_template('accounts.html',accounts=store().accounts(g.user['id']),selected=None,transactions=[])


@bank.get('/accounts/<int:account_id>')
@private
def account(account_id):
    selected=store().account(g.user['id'],account_id)
    rows,_=store().transactions(g.user['id'],account_id=account_id)
    event('account_viewed',entity=account_id)
    return render_template('accounts.html',accounts=[selected],selected=selected,transactions=rows)


@bank.get('/transactions')
@private
def transactions():
    page=integer(request.args.get('page','1'))
    if not 1<=page<=10000: abort(400)
    direction=request.args.get('direction','all')
    if direction not in ('all','credit','debit'): abort(400)
    account_id=integer(request.args['account']) if request.args.get('account') else None
    rows,total=store().transactions(g.user['id'],account_id=account_id,page=page,direction=direction)
    event('transactions_viewed',entity=account_id)
    return render_template('transactions.html',transactions=rows,accounts=store().accounts(g.user['id']),
                           page=page,total=total,account_id=account_id,direction=direction)


@bank.route('/transfers',methods=['GET','POST'])
@private
def transfer():
    if request.method=='POST':
        identity=store().prepare(g.user['id'],session['sid'],integer(request.form.get('source_account')),
            integer(request.form.get('beneficiary')),cents(request.form.get('amount')),request.form.get('memo','').strip(),
            request.form.get('idempotency_key'))
        event('transfer_prepared',entity=identity)
        return redirect(url_for('bank.confirm_transfer',identity=identity),code=303)
    return render_template('transfer.html',accounts=store().accounts(g.user['id']),beneficiaries=store().beneficiaries(g.user['id']),
                           idempotency_key=secrets.token_urlsafe(24))


@bank.route('/transfers/confirm/<identity>',methods=['GET','POST'])
@private
def confirm_transfer(identity):
    if request.method=='POST':
        if request.form.get('confirmed')!='yes': raise BankError('invalid_request')
        created=store().confirm(g.user['id'],session['sid'],identity)
        event('transfer_accepted' if created else 'transfer_replayed',entity=identity)
        return redirect(url_for('bank.receipt',identity=identity),code=303)
    intent=store().intent(g.user['id'],session['sid'],identity)
    if intent['state']=='completed': return redirect(url_for('bank.receipt',identity=identity),code=303)
    if intent['expires_at']<int(time.time()): raise BankError('expired',409)
    return render_template('confirm.html',intent=intent)


@bank.get('/transfers/receipt/<identity>')
@private
def receipt(identity):
    intent=store().intent(g.user['id'],session['sid'],identity)
    if intent['state']!='completed': abort(404)
    return render_template('receipt.html',intent=intent)


@bank.route('/profile',methods=['GET','POST'])
@private
def profile():
    if request.method=='POST':
        store().preferences(g.user['id'],request.form.get('notifications'))
        event('profile_preferences_updated')
        flash('Vos préférences de démonstration ont été enregistrées.','success')
        return redirect(url_for('bank.profile'),code=303)
    return render_template('profile.html')


@bank.get('/support')
def support(): return render_template('support.html')


@bank.get('/health')
def health():
    try:
        with store().connection() as conn: conn.execute('SELECT 1 FROM bank_meta').fetchone()
        return jsonify(status='ok')
    except Exception:
        event('health_failed',reason='storage_unavailable')
        return jsonify(status='unavailable'),503
