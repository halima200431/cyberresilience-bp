"""Persistent local experimental review notes. No alert creation or dispatch."""
import json, math, sqlite3, time, re
from pathlib import Path
from contextlib import contextmanager
ROOT=Path(__file__).resolve().parents[1]
PATH=ROOT/'data/integration128/bank_review.sqlite3'
@contextmanager
def store(path=None):
    path=path or PATH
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
def entries(path=None):
    with store(path or PATH) as db:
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
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT evidence FROM reviews WHERE id=?',(k,)).fetchone()
        if db.execute("SELECT 1 FROM review_history WHERE id=? AND "
                      "json_extract(CASE WHEN json_valid(notes) THEN notes ELSE '{}' END,'$.format')='studio-review-v1' LIMIT 1",(k,)).fetchone():
            raise ValueError('Décisions humaines à poursuivre dans Studio React')
        if not row:raise ValueError('Revue inconnue')
        if decision=='Alerte SOC associée':
            if alert_id not in [a['alert_id'] for a in matches(json.loads(row[0]),alerts)]:raise ValueError('Alerte concordante requise')
        else:alert_id=None
        t=datetime.now(timezone.utc).isoformat()
        db.execute('UPDATE reviews SET decision=?,notes=?,alert_id=?,updated=? WHERE id=?',(decision,notes,alert_id,t,k))
        db.execute('INSERT INTO review_history VALUES (?,?,?,?,?)',(k,decision,notes,alert_id,t))
REVIEW_FORMAT='studio-review-v1'
TRANSITIONS={
    'À examiner': {'take':'En investigation'},
    'En investigation': {'note':'En investigation', 'qualify':'En investigation', 'confirm':'Signal confirmé',
                          'false_positive':'Faux positif', 'inconclusive':'Non corroborée',
                          'close':'Clôturé'},
    **{state:{'note':state,'close':'Clôturé'} for state in
       ('Signal confirmé','Faux positif','Non corroborée','Alerte SOC associée')},
}


class ReviewConflict(ValueError):
    pass


def case_from_store(db, key):
    row=db.execute('SELECT evidence,decision,notes,alert_id,updated FROM reviews WHERE id=?',(key,)).fetchone()
    if row is None:
        return None
    evidence, decision, notes, alert_id, updated = row
    history=[]
    version=0
    for revision, status, text, linked, timestamp in db.execute(
            'SELECT rowid,decision,notes,alert_id,updated FROM review_history WHERE id=? ORDER BY rowid',(key,)):
        version=revision
        try:
            event=json.loads(text)
        except (ValueError,TypeError):
            event=None
        if not isinstance(event,dict) or event.get('format')!=REVIEW_FORMAT:
            event=dict(action='legacy',actor=None,previous_status=None,reason=text,
                       evidence_reference=key)
        history.append(dict(event,status=status,timestamp=timestamp,alert_id=linked))
    qualification=next((event for event in reversed(history) if event.get('qualification')),None)
    return dict(json.loads(evidence),decision=decision,notes=notes,alert_id=alert_id,
                decision_utc=updated,revision=version,history=history,qualification=qualification)

def read_case(key, path=None):
    with store(path or PATH) as db:
        db.execute('BEGIN')
        return case_from_store(db,key)


def dashboard(active_key, selected, path=None):
    def unpack(row):
        key,evidence,decision=row
        return key,dict(json.loads(evidence),decision=decision)

    with store(path or PATH) as db:
        db.execute('BEGIN')
        counts=dict(db.execute('SELECT decision,count(*) FROM reviews GROUP BY decision'))
        latest=db.execute('SELECT id,evidence,decision FROM reviews ORDER BY rowid DESC LIMIT 1').fetchone()
        rows=db.execute("SELECT id,evidence,decision FROM reviews ORDER BY (decision='Clôturé'), rowid DESC LIMIT 500").fetchall()
        active=db.execute('SELECT id,evidence,decision FROM reviews WHERE id=?',(active_key,)).fetchone()
        detail=case_from_store(db,selected) if selected else None
        return dict(counts=counts,latest=unpack(latest) if latest else None,
                    rows=[unpack(row) for row in rows],active=unpack(active) if active else None,
                    detail=detail, total=sum(counts.values()),
                    open_total=sum(count for status,count in counts.items() if status!='Clôturé'))

def eligible_review(key,evidence):
    from api.v81_review_signal import THRESHOLD
    review=evidence.get('review') or {}
    candidate=review.get('candidate') or {}
    score=candidate.get('trigger_score')
    return (review.get('status')=='REVIEW_CANDIDATE' and review.get('execution_allowed') is False
            and (evidence.get('audit') or {}).get('aligned') is True
            and candidate.get('trigger_input_sha256')==key
            and type(score) in (int,float) and math.isfinite(score) and THRESHOLD<score<=1)


def transition(key, action, reason, actor, revision, request_id, path=None, *, qualification=None):
    from datetime import datetime,timezone
    reason=reason.strip()
    if not actor or len(reason)>2000 or (action!='take' and len(reason)<5):
        raise ValueError('Justification requise (5 caractères minimum)')
    if action=='qualify':
        if (not isinstance(qualification,dict) or set(qualification)!= {'attack_type','evidence_note'}
                or not re.fullmatch(r"[\w][\w \-./]{2,99}",qualification.get('attack_type',''))
                or not 5<=len(qualification.get('evidence_note',''))<=1000):
            raise ValueError('Type et référence aux éléments examinés requis')
    elif qualification is not None:
        raise ValueError('Données réservées à la qualification')
    with store(path or PATH) as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT decision,alert_id,evidence FROM reviews WHERE id=?',(key,)).fetchone()
        if row is None:
            raise KeyError(key)
        prior=db.execute("SELECT notes FROM review_history WHERE id=? AND "
                         "json_extract(CASE WHEN json_valid(notes) THEN notes ELSE '{}' END,'$.request_id')=? "
                         "AND json_extract(CASE WHEN json_valid(notes) THEN notes ELSE '{}' END,'$.format')=?",
                         (key,request_id,REVIEW_FORMAT)).fetchone()
        if prior:
            event=json.loads(prior[0])
            if (event['actor'],event['action'],event['reason'],event['expected_revision'],event.get('qualification'))!=(actor,action,reason,revision,qualification):
                raise ReviewConflict('Identifiant de requête déjà utilisé')
            return
        status,alert_id,evidence=row
        if not eligible_review(key,json.loads(evidence)):
            raise ReviewConflict('Preuves historiques insuffisantes')
        current=db.execute('SELECT coalesce(max(rowid),0) FROM review_history WHERE id=?',(key,)).fetchone()[0]
        if revision!=current:
            raise ReviewConflict('Dossier modifié depuis sa lecture')
        target=TRANSITIONS.get(status,{}).get(action)
        if not target:
            raise ReviewConflict('Transition indisponible pour ce statut')
        t=datetime.now(timezone.utc).isoformat()
        event=dict(format=REVIEW_FORMAT,actor=actor,action=action,previous_status=status,reason=reason,
                   evidence_reference=key,request_id=request_id,expected_revision=revision)
        if qualification is not None:
            event['qualification']=qualification
        db.execute('UPDATE reviews SET decision=?,notes=?,updated=? WHERE id=?',(target,reason,t,key))
        db.execute('INSERT INTO review_history VALUES (?,?,?,?,?)',
                   (key,target,json.dumps(event,ensure_ascii=False),alert_id,t))


def main():
    from api.live_soc import RUNTIME, read_v81_reports, v81_audit_context, review_signal, utc
    from demo_lab.scripts.collection_guard import single_writer
    PATH.parent.mkdir(parents=True,exist_ok=True)
    with single_writer(PATH.with_suffix('.lock')):
        while True:
            try:
                now=time.time(); health={}; reports={}
                for key, (meta, report) in read_v81_reports(RUNTIME,now).items():
                    health[key],reports[key]=meta,report
                review=review_signal(RUNTIME,reports,health,now)
                capture(dict(generated_utc=utc(now),v81_review=review,
                             v81_audit_context=v81_audit_context(reports['coverage'],reports['v81'],review)))
            except (OSError,ValueError,KeyError,sqlite3.Error):print('Journal: lecture temporairement indisponible',flush=True)
            time.sleep(2)
if __name__=='__main__':main()
