"""All data is temporary and fictional. No external network or main backend imports."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import io
import json
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
from werkzeug.security import generate_password_hash
from demo_lab.webapp import create_app
from demo_lab.webapp.store import BankError, cents


def token(response):
    match=re.search(r'name="csrf_token" value="([^"]+)"',response.get_data(as_text=True))
    if not match: raise AssertionError('Expected CSRF form')
    return match.group(1)


class BankTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password=secrets.token_urlsafe(24)
        cls.bootstrap=dict(schema_version=1,secret_key=secrets.token_urlsafe(48),users=[
            dict(username=f'demo.user{i}',password_hash=generate_password_hash(cls.password,method='pbkdf2:sha256:1000000'),
                 display_name=f'Profil {i} Démo',email=f'user{i}@resilix.invalid') for i in (1,2)])

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='bank-test-')
        self.addCleanup(self.temp.cleanup)
        self.logs=io.StringIO()
        self.config=dict(TESTING=True,BOOTSTRAP=self.bootstrap,DATABASE=str(Path(self.temp.name)/'bank.sqlite3'),LOG_SINK=self.logs)
        self.app=create_app(self.config); self.client=self.app.test_client(); self.store=self.app.extensions['bank_store']

    def login(self,client=None,username='demo.user1'):
        client=client or self.client
        csrf=token(client.get('/login'))
        response=client.post('/login',data=dict(csrf_token=csrf,username=username,password=self.password))
        self.assertEqual(response.status_code,303)
        return token(client.get('/dashboard'))

    def prepare(self,amount='12,34',memo='Virement de test'):
        page=self.client.get('/transfers'); csrf=token(page)
        key=re.search(r'name="idempotency_key" value="([^"]+)"',page.get_data(as_text=True)).group(1)
        data=dict(csrf_token=csrf,idempotency_key=key,source_account='11',beneficiary='1',amount=amount,memo=memo)
        return self.client.post('/transfers',data=data),data

    def test_start_home_health(self):
        self.assertEqual(self.client.get('/').status_code,200)
        self.assertIn('Aucune opération bancaire réelle',self.client.get('/').get_data(as_text=True))
        response=self.client.get('/health')
        self.assertEqual(response.json,{'status':'ok'})
        self.assertNotIn('database',response.get_data(as_text=True))

    def test_public_support_and_local_assets(self):
        for url in ['/support','/static/css/bank.css','/static/js/bank.js']:
            with self.subTest(url=url): self.assertEqual(self.client.get(url).status_code,200)
        self.assertNotIn('https://',self.client.get('/').get_data(as_text=True))

    def test_private_pages_require_login(self):
        for url in ['/dashboard','/accounts','/accounts/11','/transactions','/transfers','/profile']:
            with self.subTest(url=url):
                response=self.client.get(url)
                self.assertEqual(response.status_code,303)
                self.assertTrue(response.location.endswith('/login'))

    def test_valid_login_and_cookie_flags(self):
        csrf=token(self.client.get('/login'))
        r=self.client.post('/login',data=dict(csrf_token=csrf,username='demo.user1',password=self.password))
        self.assertEqual(r.status_code,303)
        cookie=r.headers['Set-Cookie']
        self.assertIn('HttpOnly',cookie); self.assertIn('SameSite=Strict',cookie)
        self.assertNotIn('Secure;',cookie)
        self.assertEqual(self.client.get('/dashboard').status_code,200)

    def test_generic_invalid_credentials(self):
        for username,password in [('demo.user1','incorrect'),('not-a-user',self.password),("nobody' OR '1'='1",self.password)]:
            with self.subTest(username=username):
                csrf=token(self.client.get('/login'))
                r=self.client.post('/login',data=dict(csrf_token=csrf,username=username,password=password))
                self.assertEqual(r.status_code,401)
                self.assertIn('Connexion impossible',r.get_data(as_text=True))

    def test_login_rate_limit_persists(self):
        csrf=token(self.client.get('/login'))
        statuses=[self.client.post('/login',data=dict(csrf_token=csrf,username='unknown',password='incorrect')).status_code for _ in range(6)]
        self.assertEqual(statuses,[401]*5+[429])

    def test_logout_revokes_session(self):
        csrf=self.login(); cookie=self.client.get_cookie('resilix_bank_session').value
        self.assertEqual(self.client.post('/logout',data={'csrf_token':csrf}).status_code,303)
        self.client.set_cookie('resilix_bank_session',cookie)
        self.assertEqual(self.client.get('/dashboard').status_code,303)

    def test_expired_session_is_rejected(self):
        self.login()
        with self.store.connection(write=True) as conn: conn.execute('UPDATE sessions SET expires_at=0')
        self.assertEqual(self.client.get('/accounts').status_code,303)

    def test_session_csrf_rotates_at_login(self):
        before=token(self.client.get('/login')); after=self.login()
        self.assertNotEqual(before,after)
        self.assertEqual(self.client.post('/logout',data={'csrf_token':before}).status_code,403)

    def test_account_ownership_and_nonexistent(self):
        self.login()
        self.assertEqual(self.client.get('/accounts/11').status_code,200)
        for identity in (21,999): self.assertEqual(self.client.get(f'/accounts/{identity}').status_code,404)
        self.assertNotIn('DEMO-02-',self.client.get('/accounts').get_data(as_text=True))

    def test_transactions_filter_and_pagination(self):
        self.login()
        self.assertEqual(self.client.get('/transactions?direction=debit&account=11').status_code,200)
        self.assertEqual(self.client.get('/transactions?page=2').status_code,200)
        for url in ['/transactions?account=21','/transactions?page=-1','/transactions?direction=invalid']:
            self.assertIn(self.client.get(url).status_code,(400,404))

    def test_money_exact_parsing(self):
        for value,expected in [('0.01',1),('12,34',1234),('10',1000),('1.2',120)]:
            with self.subTest(value=value): self.assertEqual(cents(value),expected)

    def test_invalid_money(self):
        for value in ['0','-1','NaN','Infinity','1e2','1.001','1_000','100000.01','01.00','1,2.3',None]:
            with self.subTest(value=value):
                with self.assertRaises(BankError): cents(value)

    def test_valid_transfer_requires_confirmation_and_exact_ledger(self):
        self.login(); before={a['id']:a['balance_cents'] for a in self.store.accounts(1)}
        prepared,data=self.prepare(); self.assertEqual(prepared.status_code,303)
        self.assertEqual({a['id']:a['balance_cents'] for a in self.store.accounts(1)},before)
        confirm=self.client.get(prepared.location); self.assertEqual(confirm.status_code,200)
        result=self.client.post(prepared.location,data={'csrf_token':token(confirm),'confirmed':'yes'})
        self.assertEqual(result.status_code,303)
        self.assertIn('Virement simulé confirmé',self.client.get(result.location).get_data(as_text=True))
        after={a['id']:a['balance_cents'] for a in self.store.accounts(1)}
        self.assertEqual(after[11],before[11]-1234); self.assertEqual(after[12],before[12]+1234)
        with self.store.connection() as conn:
            identity=prepared.location.rsplit('/',1)[-1]
            self.assertEqual(conn.execute('SELECT SUM(amount_cents) FROM transactions WHERE transfer_id=?',(identity,)).fetchone()[0],0)
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM transactions WHERE transfer_id=?',(identity,)).fetchone()[0],2)

    def test_prepare_double_submit_and_conflict(self):
        self.login(); first,data=self.prepare()
        self.assertEqual(self.client.post('/transfers',data=data).location,first.location)
        self.assertEqual(self.client.post('/transfers',data={**data,'amount':'13.00'}).status_code,409)

    def test_confirmation_double_submit(self):
        self.login(); prepared,_=self.prepare(); csrf=token(self.client.get(prepared.location))
        first=self.client.post(prepared.location,data={'csrf_token':csrf,'confirmed':'yes'})
        before=self.store.accounts(1)
        again=self.client.post(prepared.location,data={'csrf_token':csrf,'confirmed':'yes'})
        self.assertEqual(first.location,again.location); self.assertEqual(self.store.accounts(1),before)

    def test_confirmation_checkbox_and_expiration(self):
        self.login(); prepared,_=self.prepare(); csrf=token(self.client.get(prepared.location))
        self.assertEqual(self.client.post(prepared.location,data={'csrf_token':csrf}).status_code,400)
        with self.store.connection(write=True) as conn: conn.execute('UPDATE transfer_intents SET expires_at=0')
        self.assertEqual(self.client.post(prepared.location,data={'csrf_token':csrf,'confirmed':'yes'}).status_code,409)

    def test_cross_user_source_beneficiary_and_confirmation_refused(self):
        self.login(); prepared,data=self.prepare()
        self.assertEqual(self.client.post('/transfers',data={**data,'idempotency_key':secrets.token_urlsafe(24),'source_account':'21'}).status_code,404)
        self.assertEqual(self.client.post('/transfers',data={**data,'idempotency_key':secrets.token_urlsafe(24),'beneficiary':'3'}).status_code,404)
        other=self.app.test_client(); self.login(other,'demo.user2')
        self.assertEqual(other.get(prepared.location).status_code,404)

    def test_insufficient_funds_and_invalid_amount(self):
        self.login(); before=self.store.accounts(1)
        r,_=self.prepare('99999.00'); self.assertEqual(r.status_code,400)
        r,_=self.prepare('-1'); self.assertEqual(r.status_code,400)
        self.assertEqual(self.store.accounts(1),before)

    def test_balance_rechecked_at_confirmation(self):
        self.login(); prepared,_=self.prepare('20000.00'); csrf=token(self.client.get(prepared.location))
        with self.store.connection(write=True) as conn: conn.execute('UPDATE accounts SET balance_cents=0 WHERE id=11')
        target=self.store.account(1,12)['balance_cents']
        self.assertEqual(self.client.post(prepared.location,data={'csrf_token':csrf,'confirmed':'yes'}).status_code,400)
        self.assertEqual(self.store.account(1,12)['balance_cents'],target)

    def test_csrf_and_origin_on_sensitive_forms(self):
        self.assertEqual(self.client.post('/login',data={'username':'demo.user1','password':self.password}).status_code,403)
        csrf=self.login()
        self.assertEqual(self.client.post('/profile',data={'csrf_token':'jeton égaré','notifications':'all'}).status_code,403)
        for url in ['/logout','/profile','/transfers']:
            with self.subTest(url=url): self.assertEqual(self.client.post(url,data={}).status_code,403)
        self.assertEqual(self.client.post('/profile',data={'csrf_token':csrf,'notifications':'all'},headers={'Origin':'http://outside.invalid'}).status_code,403)

    def test_profile_preferences(self):
        csrf=self.login()
        self.assertEqual(self.client.post('/profile',data={'csrf_token':csrf,'notifications':'all'}).status_code,303)
        self.assertEqual(self.store.user_by_name('demo.user1')['notifications'],'all')
        self.assertEqual(self.client.post('/profile',data={'csrf_token':csrf,'notifications':'unknown'}).status_code,400)

    def test_errors_and_no_internal_trace(self):
        self.login()
        for url,method,expected in [('/absent','get',404),('/logout','get',405),('/transactions?page=no','get',400)]:
            with self.subTest(code=expected): self.assertEqual(getattr(self.client,method)(url).status_code,expected)
        with patch.object(self.store,'accounts',side_effect=RuntimeError('DO-NOT-EXPOSE-INTERNAL')):
            response=self.client.get('/accounts')
        self.assertEqual(response.status_code,500)
        self.assertNotIn('DO-NOT-EXPOSE-INTERNAL',response.get_data(as_text=True)+self.logs.getvalue())

    def test_security_headers_and_request_correlation(self):
        response=self.client.get('/')
        self.assertRegex(response.headers['X-Request-ID'],r'^[a-f0-9]{32}$')
        for name in ['Content-Security-Policy','X-Frame-Options','X-Content-Type-Options','Referrer-Policy']:
            self.assertIn(name,response.headers)
        self.assertEqual(self.client.get('/',headers={'Host':'external.invalid'}).status_code,400)

    def test_structured_application_logs_no_secrets_or_form_values(self):
        csrf=self.login(); response,data=self.prepare(memo='PRIVATE-MEMO-NEVER-LOG')
        self.client.post(response.location,data={'csrf_token':csrf,'confirmed':'yes'})
        raw=self.logs.getvalue(); rows=[json.loads(line) for line in raw.splitlines()]
        for name in ['service_started','login_succeeded','transfer_prepared','transfer_accepted']:
            self.assertIn(name,{r['event'] for r in rows})
        for secret in [self.password,self.bootstrap['secret_key'],csrf,'PRIVATE-MEMO-NEVER-LOG',data['idempotency_key'],self.client.get_cookie('resilix_bank_session').value]:
            self.assertNotIn(secret,raw)
        self.assertTrue(all(r['kind']=='application' and r['simulation'] is True and r['timestamp'].endswith('Z') for r in rows))

    def test_html_escaping(self):
        self.login(); prepared,_=self.prepare(memo='<b>Un libellé</b>')
        html=self.client.get(prepared.location).get_data(as_text=True)
        self.assertIn('&lt;b&gt;Un libellé&lt;/b&gt;',html)
        self.assertNotIn('<b>Un libellé</b>',html)

    def test_database_initialization_is_non_destructive_and_restart_persists(self):
        self.login(); prepared,_=self.prepare(); self.client.post(prepared.location,data={'csrf_token':token(self.client.get(prepared.location)),'confirmed':'yes'})
        before=self.store.accounts(1)
        self.store.initialize(self.bootstrap['users']); restarted=create_app(self.config)
        self.assertEqual(restarted.extensions['bank_store'].accounts(1),before)
        with self.store.connection() as conn:
            self.assertEqual(conn.execute('PRAGMA foreign_key_check').fetchall(),[])
            for row in conn.execute('SELECT id,balance_cents FROM accounts'):
                total=conn.execute('SELECT SUM(amount_cents) FROM transactions WHERE account_id=?',(row['id'],)).fetchone()[0]
                self.assertEqual(row['balance_cents'],total)

    def test_concurrent_confirmations_write_one_balanced_transfer(self):
        self.login(); prepared,_=self.prepare(); identity=prepared.location.rsplit('/',1)[-1]
        with self.client.session_transaction() as session: sid=session['sid']
        before=self.store.account(1,11)['balance_cents']
        with ThreadPoolExecutor(max_workers=4) as pool:
            created=list(pool.map(lambda _:self.store.confirm(1,sid,identity),range(8)))
        self.assertEqual(sum(created),1)
        self.assertEqual(self.store.account(1,11)['balance_cents'],before-1234)
        with self.store.connection() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM transactions WHERE transfer_id=?',(identity,)).fetchone()[0],2)


if __name__=='__main__': unittest.main()
