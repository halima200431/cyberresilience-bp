"""Dedicated SQLite ledger; exact cents, ownership and atomic idempotent transfers."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
from uuid import uuid4

MAX_AMOUNT=10_000_000  # 100,000 MAD per simulated transfer.
MAX_BALANCE=1_000_000_000_000


class BankError(Exception):
    def __init__(self,code,status=400):
        self.code,self.status=code,status


def cents(value):
    if not isinstance(value,str) or not re.fullmatch(r'(?:0|[1-9][0-9]{0,8})(?:[.,][0-9]{1,2})?',value.strip()):
        raise BankError('invalid_amount')
    parts=re.split('[.,]',value.strip())
    amount=int(parts[0])*100+int(parts[1].ljust(2,'0') if len(parts)>1 else '0')
    if not 1<=amount<=MAX_AMOUNT: raise BankError('invalid_amount')
    return amount


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')


class Store:
    def __init__(self,path): self.path=Path(path)

    @contextmanager
    def connection(self,write=False):
        conn=sqlite3.connect(self.path,timeout=10,isolation_level=None)
        conn.row_factory=sqlite3.Row
        try:
            conn.execute('PRAGMA foreign_keys=ON')
            conn.execute('PRAGMA busy_timeout=10000')
            if write: conn.execute('BEGIN IMMEDIATE')
            yield conn
            if write: conn.commit()
        except BaseException:
            if write: conn.rollback()
            raise
        finally: conn.close()

    def initialize(self,users):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        statements=[
            'CREATE TABLE IF NOT EXISTS bank_meta(version INTEGER PRIMARY KEY)',
            '''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,display_name TEXT NOT NULL,email TEXT NOT NULL,
                notifications TEXT NOT NULL DEFAULT 'important' CHECK(notifications IN ('important','all','none')))''',
            '''CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),
                reference TEXT NOT NULL UNIQUE,label TEXT NOT NULL,currency TEXT NOT NULL CHECK(currency='MAD'),
                balance_cents INTEGER NOT NULL CHECK(typeof(balance_cents)='integer' AND balance_cents BETWEEN 0 AND 1000000000000))''',
            '''CREATE TABLE IF NOT EXISTS beneficiaries(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),
                target_account_id INTEGER NOT NULL REFERENCES accounts(id),label TEXT NOT NULL,
                UNIQUE(user_id,target_account_id))''',
            '''CREATE TABLE IF NOT EXISTS sessions(sid_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),
                expires_at INTEGER NOT NULL)''',
            '''CREATE TABLE IF NOT EXISTS login_limits(bucket TEXT PRIMARY KEY,started_at INTEGER NOT NULL,attempts INTEGER NOT NULL)''',
            '''CREATE TABLE IF NOT EXISTS transfer_intents(id TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),
                session_hash TEXT NOT NULL,idempotency_key TEXT NOT NULL,source_account_id INTEGER NOT NULL REFERENCES accounts(id),
                beneficiary_id INTEGER NOT NULL REFERENCES beneficiaries(id),amount_cents INTEGER NOT NULL
                CHECK(typeof(amount_cents)='integer' AND amount_cents BETWEEN 1 AND 10000000),memo TEXT NOT NULL,
                created_at TEXT NOT NULL,expires_at INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','completed')),
                completed_at TEXT,UNIQUE(user_id,idempotency_key))''',
            '''CREATE TABLE IF NOT EXISTS transactions(id INTEGER PRIMARY KEY,account_id INTEGER NOT NULL REFERENCES accounts(id),
                transfer_id TEXT REFERENCES transfer_intents(id),amount_cents INTEGER NOT NULL
                CHECK(typeof(amount_cents)='integer' AND amount_cents!=0),description TEXT NOT NULL,category TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status='completed'),created_at TEXT NOT NULL,UNIQUE(transfer_id,account_id))''',
            'CREATE INDEX IF NOT EXISTS transactions_account ON transactions(account_id,created_at DESC)',
        ]
        with self.connection(write=True) as conn:
            for statement in statements: conn.execute(statement)
            version=conn.execute('SELECT version FROM bank_meta').fetchone()
            if version:
                if version['version']!=1: raise RuntimeError('Unsupported demo database version')
                actual={r['username'] for r in conn.execute('SELECT username FROM users')}
                if actual!={u['username'] for u in users}: raise RuntimeError('Keep the original demo bootstrap for this database')
                return
            if conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]: raise RuntimeError('Unversioned demo data requires manual review')
            now=datetime.now(timezone.utc)
            for i,u in enumerate(users):
                uid=i+1
                conn.execute('INSERT INTO users(id,username,password_hash,display_name,email) VALUES (?,?,?,?,?)',
                             (uid,u['username'],u['password_hash'],u['display_name'],u['email']))
                main=uid*10+1; savings=uid*10+2
                entries=[(3_250_000,'Revenu mensuel fictif','Revenu',9),(-425_000,'Loyer de démonstration','Logement',7),
                         (-68_400,'Courses du quotidien','Quotidien',5),(-24_900,'Mobilité urbaine','Mobilité',3),
                         (-89_000,'Énergie et services','Services',2),(-32_000,'Loisirs de démonstration','Loisirs',1)]
                if i: entries=[(3_650_000,'Revenu fictif','Revenu',8),(-175_000,'Dépense de démonstration','Quotidien',2)]
                conn.execute('INSERT INTO accounts VALUES (?,?,?,?,?,?)',(main,uid,f'DEMO-{uid:02d}-1180','Compte quotidien','MAD',sum(e[0] for e in entries)))
                reserve=8_600_000 if not i else 4_500_000
                conn.execute('INSERT INTO accounts VALUES (?,?,?,?,?,?)',(savings,uid,f'DEMO-{uid:02d}-6092','Réserve personnelle','MAD',reserve))
                for amount,description,category,days in entries+[(reserve,'Solde initial fictif','Épargne',14)]:
                    account=savings if category=='Épargne' else main
                    date=(now-timedelta(days=days)).isoformat(timespec='seconds').replace('+00:00','Z')
                    conn.execute('INSERT INTO transactions(account_id,amount_cents,description,category,status,created_at) VALUES (?,?,?,?,?,?)',
                                 (account,amount,description,category,'completed',date))
            for uid in range(1,len(users)+1):
                conn.execute('INSERT INTO beneficiaries(user_id,target_account_id,label) VALUES (?,?,?)',(uid,uid*10+2,'Ma réserve personnelle'))
                other=(uid%len(users))+1
                conn.execute('INSERT INTO beneficiaries(user_id,target_account_id,label) VALUES (?,?,?)',(uid,other*10+1,'Bénéficiaire Démo'))
            conn.execute('INSERT INTO bank_meta VALUES (1)')
            if conn.execute('PRAGMA foreign_key_check').fetchall(): raise RuntimeError('Demo integrity check failed')

    def user_by_name(self,name):
        with self.connection() as conn:
            row=conn.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
            return dict(row) if row else None

    def session_user(self,sid):
        if not isinstance(sid,str): return None
        with self.connection() as conn:
            row=conn.execute('''SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
                WHERE s.sid_hash=? AND s.expires_at>?''',(hashlib.sha256(sid.encode()).hexdigest(),int(time.time()))).fetchone()
            return dict(row) if row else None

    def login(self,uid,sid,expires):
        with self.connection(write=True) as conn:
            conn.execute('INSERT INTO sessions VALUES (?,?,?)',(hashlib.sha256(sid.encode()).hexdigest(),uid,expires))

    def logout(self,sid):
        with self.connection(write=True) as conn:
            conn.execute('DELETE FROM sessions WHERE sid_hash=?',(hashlib.sha256(sid.encode()).hexdigest(),))

    def login_slot(self,buckets):
        now=int(time.time())
        with self.connection(write=True) as conn:
            for bucket,limit in buckets:
                row=conn.execute('SELECT * FROM login_limits WHERE bucket=?',(bucket,)).fetchone()
                if row and now-row['started_at']<300 and row['attempts']>=limit: return False
            for bucket,_ in buckets:
                conn.execute('''INSERT INTO login_limits VALUES (?,?,1) ON CONFLICT(bucket) DO UPDATE SET
                    attempts=CASE WHEN ?-started_at>=300 THEN 1 ELSE attempts+1 END,
                    started_at=CASE WHEN ?-started_at>=300 THEN ? ELSE started_at END''',(bucket,now,now,now,now))
        return True

    def accounts(self,uid):
        with self.connection() as conn: return [dict(r) for r in conn.execute('SELECT * FROM accounts WHERE user_id=? ORDER BY id',(uid,))]

    def account(self,uid,account_id):
        with self.connection() as conn:
            row=conn.execute('SELECT * FROM accounts WHERE id=? AND user_id=?',(account_id,uid)).fetchone()
            if row is None: raise BankError('not_found',404)
            return dict(row)

    def beneficiaries(self,uid):
        with self.connection() as conn:
            return [dict(r) for r in conn.execute('''SELECT b.*,a.reference FROM beneficiaries b JOIN accounts a ON a.id=b.target_account_id
                WHERE b.user_id=? ORDER BY b.id''',(uid,))]

    def transactions(self,uid,*,account_id=None,page=1,direction='all',per_page=10):
        clauses=['a.user_id=?']; args=[uid]
        if account_id is not None:
            self.account(uid,account_id); clauses.append('a.id=?'); args.append(account_id)
        if direction in ('credit','debit'):
            clauses.append('t.amount_cents>0' if direction=='credit' else 't.amount_cents<0')
        where=' AND '.join(clauses)
        with self.connection() as conn:
            total=conn.execute('SELECT COUNT(*) FROM transactions t JOIN accounts a ON a.id=t.account_id WHERE '+where,args).fetchone()[0]
            rows=conn.execute('''SELECT t.*,a.label AS account_label FROM transactions t JOIN accounts a ON a.id=t.account_id WHERE '''+
                              where+' ORDER BY t.created_at DESC,t.id DESC LIMIT ? OFFSET ?',(*args,per_page,(page-1)*per_page)).fetchall()
            return [dict(r) for r in rows],total

    def spending(self,uid):
        with self.connection() as conn:
            return [dict(r) for r in conn.execute('''SELECT category,-SUM(amount_cents) AS total FROM transactions t
                JOIN accounts a ON a.id=t.account_id WHERE a.user_id=? AND amount_cents<0 GROUP BY category ORDER BY total DESC''',(uid,))]

    def prepare(self,uid,sid,source,beneficiary,amount,memo,key):
        if not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9_-]{24,80}',key): raise BankError('invalid_request')
        if not isinstance(memo,str) or len(memo)>80 or any(ord(c)<32 for c in memo): raise BankError('invalid_request')
        encoded_session=hashlib.sha256(sid.encode()).hexdigest()
        with self.connection(write=True) as conn:
            old=conn.execute('SELECT * FROM transfer_intents WHERE user_id=? AND idempotency_key=?',(uid,key)).fetchone()
            if old:
                if (old['session_hash'],old['source_account_id'],old['beneficiary_id'],old['amount_cents'],old['memo'])!=(encoded_session,source,beneficiary,amount,memo):
                    raise BankError('conflict',409)
                return old['id']
            account=conn.execute('SELECT * FROM accounts WHERE id=? AND user_id=?',(source,uid)).fetchone()
            target=conn.execute('SELECT * FROM beneficiaries WHERE id=? AND user_id=?',(beneficiary,uid)).fetchone()
            if not account or not target: raise BankError('not_found',404)
            if source==target['target_account_id']: raise BankError('same_account')
            if account['balance_cents']<amount: raise BankError('insufficient_funds')
            identity=uuid4().hex
            conn.execute('INSERT INTO transfer_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                         (identity,uid,encoded_session,key,source,beneficiary,amount,memo,stamp(),int(time.time())+600,'pending',None))
            return identity

    def intent(self,uid,sid,identity):
        with self.connection() as conn:
            row=conn.execute('''SELECT i.*,a.label AS source_label,b.label AS beneficiary_label FROM transfer_intents i
                JOIN accounts a ON a.id=i.source_account_id JOIN beneficiaries b ON b.id=i.beneficiary_id
                WHERE i.id=? AND i.user_id=? AND i.session_hash=?''',(identity,uid,hashlib.sha256(sid.encode()).hexdigest())).fetchone()
            if row is None: raise BankError('not_found',404)
            return dict(row)

    def confirm(self,uid,sid,identity):
        with self.connection(write=True) as conn:
            row=conn.execute('SELECT * FROM transfer_intents WHERE id=? AND user_id=? AND session_hash=?',
                             (identity,uid,hashlib.sha256(sid.encode()).hexdigest())).fetchone()
            if row is None: raise BankError('not_found',404)
            if row['state']=='completed': return False
            if row['expires_at']<int(time.time()): raise BankError('expired',409)
            beneficiary=conn.execute('SELECT target_account_id FROM beneficiaries WHERE id=? AND user_id=?',(row['beneficiary_id'],uid)).fetchone()
            if not beneficiary: raise BankError('not_found',404)
            target=beneficiary['target_account_id']; amount=row['amount_cents']
            changed=conn.execute('UPDATE accounts SET balance_cents=balance_cents-? WHERE id=? AND user_id=? AND balance_cents>=?',
                                 (amount,row['source_account_id'],uid,amount)).rowcount
            if changed!=1: raise BankError('insufficient_funds')
            if conn.execute('UPDATE accounts SET balance_cents=balance_cents+? WHERE id=? AND balance_cents<=?',
                            (amount,target,MAX_BALANCE-amount)).rowcount!=1: raise BankError('balance_limit',409)
            date=stamp(); description=row['memo'] or 'Virement fictif'
            for account,delta in [(row['source_account_id'],-amount),(target,amount)]:
                conn.execute('INSERT INTO transactions(account_id,transfer_id,amount_cents,description,category,status,created_at) VALUES (?,?,?,?,?,?,?)',
                             (account,identity,delta,description,'Virement','completed',date))
            conn.execute("UPDATE transfer_intents SET state='completed',completed_at=? WHERE id=?",(date,identity))
            return True

    def preferences(self,uid,value):
        if value not in ('important','all','none'): raise BankError('invalid_request')
        with self.connection(write=True) as conn: conn.execute('UPDATE users SET notifications=? WHERE id=?',(value,uid))
