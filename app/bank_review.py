"""Persistent local experimental review notes. No alert creation or dispatch."""
import json, sqlite3, time, re
from pathlib import Path
from contextlib import contextmanager
ROOT=Path(__file__).resolve().parents[1]
PATH=ROOT/'data/integration128/bank_review.sqlite3'
@contextmanager
def store(path=PATH):
    path.parent.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(path,timeout=5)
    try:
        with db:
            db.execute('CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, evidence TEXT NOT NULL, decision TEXT NOT NULL DEFAULT "À examiner", notes TEXT NOT NULL DEFAULT "", alert_id TEXT, updated TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS review_history (id TEXT, decision TEXT, notes TEXT, alert_id TEXT, updated TEXT)')
            yield db
    finally: db.close()
def capture(d,path=PATH):
    r=d.get('v81_review') or {}; a=d.get('v81_audit_context') or {}; c=r.get('candidate') or {}; k=c.get('trigger_input_sha256','')
    if r.get('status')!='REVIEW_CANDIDATE' or a.get('aligned') is not True or r.get('execution_allowed') is not False or not isinstance(k,str) or not re.fullmatch('[a-f0-9]{64}',k): return False
    evidence=json.dumps(dict(review=r,audit=a,first_seen_utc=d['generated_utc']),ensure_ascii=False,allow_nan=False)
    with store(path) as db:
        return db.execute('INSERT OR IGNORE INTO reviews(id,evidence) VALUES (?,?)',(k,evidence)).rowcount==1
def entries(path=PATH):
    with store(path) as db:
        return {k:dict(json.loads(e),decision=d,notes=n,alert_id=a,decision_utc=u) for k,e,d,n,a,u in db.execute('SELECT * FROM reviews ORDER BY rowid DESC LIMIT 500')}
def matches(entry,alerts):
    from datetime import datetime
    c=entry['review']['candidate']; parse=lambda s:datetime.fromisoformat(s.replace('Z','+00:00'))
    result=[]
    for a in alerts:
        try:
            delta=(parse(a['timestamp'])-parse(c['trigger_window_utc'])).total_seconds()
            if a.get('simulation') is True and a.get('service_id')=='SVC-PORTAL-DEMO' and a.get('attack_type_source')!='unknown' and 0<=delta<=300 and parse(c['trigger_scored_utc'])<=parse(a['timestamp']):result.append(a)
        except (ValueError,KeyError,TypeError):continue
    return result
def save(k,decision,notes,alert_id,alerts,path=PATH):
    from datetime import datetime,timezone
    if decision not in ('À examiner','En investigation','Non corroborée','Alerte SOC associée') or len(notes)>4000 or (decision!='À examiner' and not notes.strip()):raise ValueError('Justification requise')
    with store(path) as db:
        row=db.execute('SELECT evidence FROM reviews WHERE id=?',(k,)).fetchone()
        if not row:raise ValueError('Revue inconnue')
        if decision=='Alerte SOC associée':
            if alert_id not in [a['alert_id'] for a in matches(json.loads(row[0]),alerts)]:raise ValueError('Alerte concordante requise')
        else:alert_id=None
        t=datetime.now(timezone.utc).isoformat()
        db.execute('UPDATE reviews SET decision=?,notes=?,alert_id=?,updated=? WHERE id=?',(decision,notes,alert_id,t,k))
        db.execute('INSERT INTO review_history VALUES (?,?,?,?,?)',(k,decision,notes,alert_id,t))
def main():
    from api.live_soc import RUNTIME, read_report, v81_audit_context, review_signal, utc
    from demo_lab.scripts.collection_guard import single_writer
    PATH.parent.mkdir(parents=True,exist_ok=True)
    with single_writer(PATH.with_suffix('.lock')):
        while True:
            try:
                now=time.time(); health={}; reports={}
                for key in ('pipeline','features','coverage','v81'):
                    health[key],reports[key]=read_report(RUNTIME,key,now)
                capture(dict(generated_utc=utc(now),v81_review=review_signal(RUNTIME,reports,health,now),v81_audit_context=v81_audit_context(reports['coverage'],reports['v81'],health)))
            except (OSError,ValueError,KeyError,sqlite3.Error):print('Journal: lecture temporairement indisponible',flush=True)
            time.sleep(2)
if __name__=='__main__':main()
