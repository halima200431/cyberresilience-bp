"""Recette isolée sur la banque locale. Seul effet distant : une consultation normale."""
import sys, time, json, http.client, sqlite3
from pathlib import Path
from contextlib import closing
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'ai/proactive_v81'))
import qualified_snapshot as q

def observe():
    engine=q.old.load_engine()
    reference=q.training_reference(q.DEFAULT_REFERENCE)
    t=time.time()
    with closing(http.client.HTTPConnection('127.0.0.1',8080,timeout=5)) as client:
        client.request('HEAD','/')
        status=client.getresponse().status
        if status!=200:raise RuntimeError('Banque indisponible')
    seen=set()
    with closing(q.old.open_history(':memory:')) as db:
        while time.time()-t<270:
            time.sleep(2)
            a=q.old.read_report(q.audit.STATE/'latest.json')
            if a['generated_utc'] in seen:continue
            seen.add(a['generated_utc'])
            up=q.old.read_report(q.fe.INPUT)
            try:
                cutoff=q.validate(a,up,time.time())
                if cutoff<t:continue
                q.check_health(a)
                rows=q.fe.read_rows(q.fe.DB,cutoff-900,cutoff)
                rep=q.evaluate(a,up,rows,engine,db,time.time(),reference)
            except (ValueError,RuntimeError,OSError,sqlite3.Error):
                continue
            scores=[x for x in rep['scores'] if q.old.timestamp(x['window_end_utc'])>=t]
            if scores:
                result={k:rep[k] for k in ('generated_utc','training_comparison_status','window_states','source_production_observed','event_to_index_latency','live_scoring_ready','authorized_zero_count','coverage','bank_snapshot_active_distribution')}
                result.update(request_utc=q.lp.utc(t),method='HEAD /',http_status=status,scores=scores,
                              scope='isolated snapshot, concurrent bank activity, no event attribution')
                path=root/'docs/validation2026'/('bank-'+str(int(t))+'.json')
                path.write_text(json.dumps(result,indent=2),encoding='utf8')
                print(path,rep['window_states'],scores[-1]['window_end_to_score_seconds'])
                return
    raise SystemExit('Pas de fenêtre rapprochée après consultation dans la limite de 270 s')

if __name__=='__main__':observe()
