"""RESILIX AI: offline proactive SOC replay. Python 3.10+, standard library."""
import argparse, bisect, collections, csv, datetime as dt, hashlib, io, itertools, json, math, re, sys, zipfile
from pathlib import Path

SCENARIOS = ('fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson')
TRAIN = SCENARIOS[:5]; VALID = ('wardbeck',); TEST = ('wheeler','wilson')
FLOW_FILES = ('tcp_complete.csv','tcp_nocomplete.csv','udp_complete.csv')
FEATURES = ('flows','incomplete_tcp','udp','max_client_targets','max_client_ports','alerts','suricata','aminer','high_alerts','scan_alerts','auth_failures','web_alerts')
EARLY = {'network_scans','service_scans','wpscan','dirb'}
CRITICAL = {'webshell','cracking','reverse_shell','privilege_escalation','service_stop','dnsteal'}
RECOMMEND = {'max_client_targets':'Examiner les connexions vers plusieurs destinations; verifier les scans autorises.', 'max_client_ports':'Examiner la diversite des ports et les services exposes.', 'scan_alerts':'Investiguer les indices de reconnaissance; verifier les scanners legitimes.', 'auth_failures':'Examiner les echecs de connexion; verifier MFA et comptes concernes.', 'web_alerts':'Examiner les requetes web et verifier les protections WAF.', 'high_alerts':'Trier les alertes severes et verifier les actifs concernes.'}

def epoch(value):
    if value is None or isinstance(value,bool): raise ValueError('missing timestamp')
    try:
        t = float(value)
    except (TypeError, ValueError):
        s = str(value).strip().replace('Z','+00:00')
        d = dt.datetime.fromisoformat(s)
        if d.tzinfo is None: raise ValueError('timezone missing')
        t = d.timestamp()
    if not math.isfinite(t): raise ValueError('nonfinite timestamp')
    while t > 1e10: t /= 1000
    if not 946684800 <= t < 4102444800: raise ValueError('timestamp outside 2000-2100')
    return t

def colname(name):
    return re.sub(r':\d+$','', re.sub(r'^#(?:\d+#)?','',name.strip().lower()))

def flow_schema(header, kind):
    cols = {colname(x):x for x in header}
    if len(cols) != len(header): raise ValueError(f'{kind}: duplicate normalized headers')
    def need(*names):
        for name in names:
            if name in cols: return cols[name]
        raise ValueError(f'{kind}: missing {names}; headers={header}')
    schema={'src':need('c_ip'),'dst':need('s_ip'),'port':need('s_port')}
    if kind.startswith('udp') and 'c_durat' in cols:
        # Tstat UDP: absolute first timestamps in ms, directional durations in seconds.
        schema.update(mode='udp_duration_seconds',client=[need('c_first_abs'),need('c_durat'),need('c_pkts_all')],server=[need('s_first_abs'),need('s_durat'),need('s_pkts_all')])
    elif kind.startswith('udp'):
        schema.update(mode='udp_explicit_end',first=need('c_first_abs'),ends=[need('c_last_abs','last')]+([cols['s_last_abs']] if 's_last_abs' in cols else []))
    else:
        schema.update(mode='tcp_explicit_end',first=need('first'),ends=[need('last')])
    return schema

def udp_direction_end(row, fields):
    first,duration,packets=fields
    n=float(row[packets])
    if not math.isfinite(n) or n<0 or not n.is_integer(): raise ValueError('invalid UDP packet count')
    if n==0: return None # no packet in this direction: ignore placeholder timestamps/durations
    start=epoch(row[first]); d=float(row[duration])
    if not math.isfinite(d) or d<0: raise ValueError('invalid UDP duration')
    end=start+d
    if not 946684800 <= end < 4102444800: raise ValueError('UDP end outside 2000-2100')
    return end

def flow_event(row, schema, kind):
    if schema['mode']=='udp_duration_seconds':
        times=[t for direction in ('client','server') if (t:=udp_direction_end(row,schema[direction])) is not None]
        if not times: raise ValueError('UDP flow has no observed packets')
    else:
        start=epoch(row[schema['first']]); times=[]
        for k in schema['ends']:
            raw=row.get(k)
            if raw not in (None,'','-','0','0.0','-1','-1.0'):
                times.append(epoch(raw))
        if not times or max(times)<start: raise ValueError('missing/invalid flow end')
    port=float(row[schema['port']]); a=row[schema['src']].strip(); b=row[schema['dst']].strip()
    if not a or not b or not math.isfinite(port) or not port.is_integer() or not 0<=port<=65535: raise ValueError('invalid endpoints')
    return max(times),a,b,int(port),kind

def alert_event(obj, kind):
    if kind=='aminer':
        log=obj['LogData']; times=log['DetectionTimestamp']; t=epoch(times[-1] if isinstance(times,list) else times)
        desc=str(obj['AnalysisComponent']['AnalysisComponentName']); severity=0; source='aminer'
    else:
        data=obj.get('data') or {}; rule=obj['rule']
        # Original log time, never Wazuh ingestion id or generated timestamp.
        t=epoch(obj.get('@timestamp') or data.get('timestamp'))
        desc=str(rule['description']); severity=int(rule.get('level',0)); source='suricata' if desc.lower().startswith('suricata:') else 'wazuh'
    d=desc.lower()
    scan=bool(re.search(r'\b(scan|scanning|nmap|wpscan|portscan|reconnaissance)\b',d))
    auth=bool(re.search(r'(authentication fail|login fail|failed login|invalid user|brute.force|failed password|login attempt fail)',d))
    web=bool(re.search(r'(web server [45]\d\d|suspicious url|web attack|forbidden (file|directory)|webshell)',d))
    return t,source,severity,scan,auth,web

class Bucket:
    def __init__(self):
        self.counts=collections.Counter(); self.targets={}; self.ports={}
    def flow(self,e):
        _,a,b,p,k=e; self.counts['flows']+=1
        self.counts['udp']+=k.startswith('udp'); self.counts['incomplete_tcp']+=k=='tcp_nocomplete.csv'
        self.targets.setdefault(a,set()).add(b); self.ports.setdefault(a,set()).add(p)
    def alert(self,e):
        _,source,sev,scan,auth,web=e; self.counts['alerts']+=1
        self.counts['suricata']+=source=='suricata'; self.counts['aminer']+=source=='aminer'
        self.counts['high_alerts']+=sev>=10; self.counts['scan_alerts']+=scan
        self.counts['auth_failures']+=auth; self.counts['web_alerts']+=web
    def features(self):
        c=dict(self.counts); c['max_client_targets']=max(map(len,self.targets.values()),default=0); c['max_client_ports']=max(map(len,self.ports.values()),default=0)
        return {f:c.get(f,0) for f in FEATURES}

def members(archive, names):
    found={}
    for m in archive.infolist():
        base=Path(m.filename.replace('\\','/')).name.lower()
        if base in names:
            if base in found: raise ValueError(f'duplicate archive member {base}')
            found[base]=m
    missing=set(names)-found.keys()
    if missing: raise ValueError(f'missing members: {sorted(missing)}')
    return found

def lines(z,m):
    return io.TextIOWrapper(z.open(m),encoding='utf-8-sig',errors='strict',newline='')

def get_labels(path):
    out=collections.defaultdict(list)
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f)
        if not {'scenario','attack','start','end'} <= set(reader.fieldnames or []): raise ValueError('labels.csv: expected scenario,attack,start,end')
        for r in reader:
            s=r['scenario'].strip().lower(); name=r['attack'].strip().lower(); a,b=epoch(r['start']),epoch(r['end'])
            if s not in SCENARIOS or b<=a or not name: raise ValueError(f'invalid phase {r}')
            out[s].append((a,b,name))
    return {s:sorted(v) for s,v in out.items()}

def phase_flags(start,end,phases):
    overlap=[n for a,b,n in phases if a<end and b>start]
    attacks=[n for n in overlap if not n.startswith('false_positive')]
    return attacks, any(n.startswith('false_positive') for n in overlap)

def sha256(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def load_scenario(root, scenario, alert_zip, am, step, phases, max_bad, quality_sink=None):
    buckets=collections.defaultdict(Bucket); quality={}; bounds={}
    if quality_sink is not None: quality_sink[scenario]={'files':quality,'status':'processing'}
    flow_path=root/'AIT-Netflow'/f'{scenario}_netflows.zip'
    def consume(name, records, parser, apply):
        n=bad=0; lo=math.inf; hi=-math.inf; examples=[]
        for record in records:
            n+=1
            try:
                e=parser(record); t=e[0]; apply(buckets[int(t//step)*step],e); lo=min(lo,t); hi=max(hi,t)
            except (ValueError,KeyError,TypeError,IndexError,AttributeError,OverflowError) as exc:
                bad+=1
                if len(examples)<3: examples.append(f'row {n}: {str(exc)[:250]}')
        quality[name]={'rows':n,'accepted':n-bad,'rejected':bad,'examples':examples,'min_epoch':lo if n>bad else None,'max_epoch':hi if n>bad else None}
        if not n or n==bad or bad/n>max_bad: raise ValueError(f'{scenario}/{name}: quality gate failed: {quality[name]}')
        bounds[name]=(lo,hi)
    with zipfile.ZipFile(flow_path) as z:
        fm=members(z,FLOW_FILES)
        for name in FLOW_FILES:
            with lines(z,fm[name]) as f:
                r=csv.DictReader(f); schema=flow_schema(r.fieldnames or [],name)
                consume(name,r,lambda x:flow_event(x,schema,name),Bucket.flow)
    for kind in ('wazuh','aminer'):
        name=f'{scenario}_{kind}.json'
        with lines(alert_zip,am[name]) as f:
            consume(name,(line for line in f if line.strip()),lambda x:alert_event(json.loads(x),kind),Bucket.alert)
    # Only active buckets in the common observable time span of both dataset families.
    flow_lo=min(bounds[n][0] for n in FLOW_FILES); flow_hi=max(bounds[n][1] for n in FLOW_FILES)
    alert_lo=min(bounds[f'{scenario}_{k}.json'][0] for k in ('wazuh','aminer')); alert_hi=max(bounds[f'{scenario}_{k}.json'][1] for k in ('wazuh','aminer'))
    lo=max(flow_lo,alert_lo); hi=min(flow_hi,alert_hi)
    if hi-lo<step: raise ValueError(f'{scenario}: no usable common time coverage')
    if not any(a<hi and b>lo for a,b,n in phases if not n.startswith('false_positive')): raise ValueError(f'{scenario}: attack phases outside common coverage')
    rows=[]
    for t,bucket in sorted(buckets.items()):
        if t<lo or t+step>hi: continue
        attacks,fp=phase_flags(t,t+step,phases)
        rows.append({'scenario':scenario,'start':t,'end':t+step,**bucket.features(),'phases':';'.join(attacks),'attack':int(bool(attacks)),'false_positive_test':int(fp)})
    if not rows: raise ValueError(f'{scenario}: no active full windows')
    return rows, {'files':quality,'common_span':[lo,hi],'active_windows':len(rows),'active_attack_windows':sum(r['attack'] for r in rows),'outside_attack_windows':sum(not r['attack'] for r in rows)}

def quantile(values,q):
    v=sorted(values)
    if not v: raise ValueError('empty quantile')
    return v[min(len(v)-1,max(0,math.ceil(q*len(v))-1))]

def fit(rows):
    # Empirical one-sided anomaly model. Only observed features are used, not identifiers or labels.
    if len(rows)<20: raise ValueError('not enough training windows (minimum 20)')
    return {f:sorted(r[f] for r in rows) for f in FEATURES}

def score(row,model):
    # Smoothed empirical tail: magnitude beyond historical maximum is retained.
    vals={}
    for f,ref in model.items():
        x=row[f]; tail=(len(ref)-bisect.bisect_left(ref,x)+1)/(len(ref)+1)
        vals[f]=-math.log10(tail)+max(0,math.log10((x+1)/(ref[-1]+1)))
    top=sorted(vals,key=lambda f:(-vals[f],f))
    return vals[top[0]],top[:3]

def evaluate(rows, phases, quality):
    tp=sum(r['priority'] and r['attack'] for r in rows); fp=sum(r['priority'] and not r['attack'] for r in rows)
    fn=sum(not r['priority'] and r['attack'] for r in rows); tn=sum(not r['priority'] and not r['attack'] for r in rows)
    div=lambda a,b:a/b if b else None
    opportunities=[]
    early_total=early_hits=0
    for s in sorted({r['scenario'] for r in rows}):
        ps=phases[s]; early=[(a,b,n) for a,b,n in ps if n in EARLY]
        if not early: continue
        a=min(x[0] for x in early)
        # Assess the reconnaissance episode, not an unrelated earlier exfiltration episode.
        critical=[(x,n) for x,y,n in ps if n in CRITICAL and x>=a]
        if not critical: continue
        b,phase=min(critical); lo,hi=quality[s]['common_span']
        eligible=lo<=a<b<=hi
        # A positive opportunity must overlap a documented reconnaissance phase and finish
        # strictly before the first subsequent critical phase. No partial-window lookahead.
        candidate=[r for r in rows if r['scenario']==s and r['start']>=a and r['end']<b and any(x<r['end'] and y>r['start'] for x,y,_ in early)] if eligible else []
        hit=min((r for r in candidate if r['priority']),key=lambda r:r['end'],default=None)
        early_total+=len(candidate); early_hits+=sum(r['priority'] for r in candidate)
        opportunities.append({'scenario':s,'eligible':eligible,'early_start':a,'critical_start':b,'critical_phase':phase,'earlier_critical_phases':[{'phase':n,'start':x} for x,y,n in ps if n in CRITICAL and x<a],'early_candidate_windows':len(candidate),'early_priority_windows':sum(r['priority'] for r in candidate),'first_priority_end':hit['end'] if hit else None,'lead_seconds':b-hit['end'] if hit else None,'latency_from_recon_start_seconds':hit['end']-a if hit else None})
    return {'tp_temporal_proxy':tp,'fp_temporal_proxy':fp,'fn_temporal_proxy':fn,'tn_temporal_proxy':tn,'precision_proxy':div(tp,tp+fp),'recall_proxy':div(tp,tp+fn),'fpr_proxy':div(fp,fp+tn),'false_priority_per_observed_active_hour':div(fp,sum(r['end']-r['start'] for r in rows if not r['attack'])/3600),'false_positive_test_windows':sum(r['false_positive_test'] for r in rows),'prioritized_false_positive_test_windows':sum(r['false_positive_test'] and r['priority'] for r in rows),'early_candidate_windows':early_total,'early_priority_windows':early_hits,'early_window_recall_proxy':div(early_hits,early_total),'intervention_opportunities':opportunities,'opportunity_coverage':div(sum(x['lead_seconds'] is not None for x in opportunities),sum(x['eligible'] for x in opportunities))}

def write_csv(path,rows):
    if not rows: raise ValueError(f'no rows for {path}')
    with path.open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

def dump(path,obj):
    path.write_text(json.dumps(obj,indent=2,ensure_ascii=False,allow_nan=False),encoding='utf-8')

def preflight(root,out,sample_rows=100):
    """Read headers and a bounded sample of every required source; no model fit."""
    report={'status':'checking','sample_rows_per_file':sample_rows,'files':{},'errors':[]}
    def fail(key,exc):
        report['errors'].append({'file':key,'error':str(exc)})
    def inspect(key,records,parser,meta):
        n=bad=0; examples=[]; times=[]
        for rec in itertools.islice(records,sample_rows):
            n+=1
            try: times.append(parser(rec)[0])
            except (ValueError,KeyError,TypeError,IndexError,AttributeError,OverflowError) as exc:
                bad+=1
                if len(examples)<3: examples.append(str(exc)[:200])
        report['files'][key]={**meta,'sampled':n,'accepted':n-bad,'rejected':bad,'examples':examples,'min_epoch':min(times,default=None),'max_epoch':max(times,default=None)}
        if not times: fail(key,ValueError('no valid sample records'))
        # Partial rejection is reported, but only the full-file quality gate determines rejection rate.
    try:
        phases=get_labels(root/'AIT-Alerts'/'labels.csv')
        missing=set(SCENARIOS)-phases.keys()
        if missing: raise ValueError(f'missing phases: {sorted(missing)}')
        report['labels']={s:len(phases[s]) for s in SCENARIOS}
    except Exception as exc: fail('AIT-Alerts/labels.csv',exc)
    for scenario in SCENARIOS:
        path=root/'AIT-Netflow'/f'{scenario}_netflows.zip'
        try:
            with zipfile.ZipFile(path) as z:
                fm=members(z,FLOW_FILES)
                for name in FLOW_FILES:
                    key=f'{scenario}/{name}'
                    try:
                        with lines(z,fm[name]) as f:
                            r=csv.DictReader(f); header=r.fieldnames or []
                            report['files'][key]={'headers':header}
                            schema=flow_schema(header,name)
                            inspect(key,r,lambda x:flow_event(x,schema,name),{'headers':header,'schema':schema})
                    except Exception as exc: fail(key,exc)
        except Exception as exc: fail(str(path),exc)
    try:
        with zipfile.ZipFile(root/'AIT-Alerts'/'ait_ads.zip') as z:
            am=members(z,[f'{s}_{k}.json' for s in SCENARIOS for k in ('wazuh','aminer')])
            for scenario in SCENARIOS:
                for kind in ('wazuh','aminer'):
                    name=f'{scenario}_{kind}.json'; key=f'{scenario}/{name}'
                    try:
                        with lines(z,am[name]) as f:
                            records=(line for line in f if line.strip())
                            inspect(key,records,lambda x:alert_event(json.loads(x),kind),{'format':'JSON lines','timestamp_policy':'original log ISO' if kind=='wazuh' else 'last DetectionTimestamp'})
                    except Exception as exc: fail(key,exc)
    except Exception as exc: fail('AIT-Alerts/ait_ads.zip',exc)
    report['status']='failed' if report['errors'] else 'passed'
    dump(out/'schema_report.json',report)
    print(f"Schema preflight: {report['status']} ({len(report['files'])} sources, {len(report['errors'])} errors)",flush=True)
    if report['errors']:
        for e in report['errors']: print(f"  {e['file']}: {e['error']}",flush=True)
        raise ValueError(f"schema preflight failed; inspect {out/'schema_report.json'}")
    return report

def run(root,out,step=30,max_bad=.01,alpha=.01):
    if step<1 or not 0<=max_bad<1 or not 0<alpha<1: raise ValueError('invalid configuration')
    out.mkdir(parents=True,exist_ok=False)
    ap=root/'AIT-Alerts'/'ait_ads.zip'; lp=root/'AIT-Alerts'/'labels.csv'
    phases=get_labels(lp); rows=[]; quality={}; manifest={}
    paths=[ap,lp]+[root/'AIT-Netflow'/f'{s}_netflows.zip' for s in SCENARIOS]
    for p in paths:
        if not p.is_file(): raise FileNotFoundError(p)
        manifest[str(p.relative_to(root))]={'sha256':sha256(p),'bytes':p.stat().st_size}
    dump(out/'manifest.json',manifest)
    preflight(root,out)
    with zipfile.ZipFile(ap) as z:
        am=members(z,[f'{s}_{k}.json' for s in SCENARIOS for k in ('wazuh','aminer')])
        for s in SCENARIOS:
            print(f'Processing {s}...',flush=True)
            if s not in phases: raise ValueError(f'missing phases for {s}')
            try:
                part,q=load_scenario(root,s,z,am,step,phases[s],max_bad,quality); rows.extend(part); quality[s]=q
            except Exception as exc:
                quality.setdefault(s,{})['status']='failed'; quality[s]['error']=str(exc)
                raise
            finally:
                dump(out/'data_quality.json',quality)
    for r in rows: r['split']='train' if r['scenario'] in TRAIN else 'validation' if r['scenario'] in VALID else 'test'
    # Unsupervised fitting uses all train windows; calibration uses only outside-attack validation windows.
    model=fit([r for r in rows if r['split']=='train'])
    val=[score(r,model)[0] for r in rows if r['split']=='validation' and not r['attack']]
    if len(val)<100: raise ValueError('minimum 100 outside-attack validation windows required')
    threshold=quantile(val,1-alpha)
    dump(out/'model.json',{'features':FEATURES,'reference':model,'threshold':threshold,'window_seconds':step,'training':'unsupervised empirical tail','alpha':alpha,'train':TRAIN,'validation':VALID,'test':TEST})
    for r in rows:
        value,top=score(r,model); r['anomaly_score']=round(value,8); r['priority']=int(value>threshold); r['top_features']=';'.join(top)
    test=[r for r in rows if r['split']=='test']; validation=[r for r in rows if r['split']=='validation']
    report={'status':'complete','window_seconds':step,'threshold':threshold,'calibration_target_proxy_fpr':alpha,'split':{'train':TRAIN,'validation':VALID,'test':TEST},'counts':dict(collections.Counter(r['split'] for r in rows)),'validation':evaluate(validation,phases,quality),'test':evaluate(test,phases,quality),'test_by_scenario':{s:evaluate([r for r in test if r['scenario']==s],phases,quality) for s in TEST},'limitations':['Scenario-wide temporal labels, not event-level truth','Offline replay using last observed flow packet, not actual export time','Only active complete windows in common temporal span; silence not evaluated','A priority before the first subsequent critical phase during documented reconnaissance is an investigation opportunity, not prevented attack or forecast','Earlier critical phases are separate episodes, not silently reordered','Outside-phase windows are not verified benign; zero false-positive-test windows means no such labeled test in the provided annotations','Actual export and alert arrival latency is not available; timestamps support offline event-time replay only']}
    write_csv(out/'windows_scored.csv',rows)
    with (out/'splunk_events.jsonl').open('w',encoding='utf-8') as f:
        for r in test:
            # No ground truth or future labels in operational export.
            top=r['top_features'].split(';'); event={'time':r['end'],'sourcetype':'resilix:proactive','event':{'scenario':r['scenario'],'window_start':r['start'],'window_end':r['end'],**{k:r[k] for k in FEATURES},'anomaly_score':r['anomaly_score'],'priority':r['priority'],'top_features':top,'recommendation':RECOMMEND.get(top[0],'Examiner les evenements correles et verifier le contexte.') if r['priority'] else 'Surveillance normale','action_mode':'human_review','scope':'scenario'}}
            f.write(json.dumps(event,ensure_ascii=False)+'\n')
    dump(out/'report.json',report); print(json.dumps(report['test'],indent=2),flush=True)
    return report

def main():
    p=argparse.ArgumentParser(); p.add_argument('--root',type=Path,required=True); p.add_argument('--out',type=Path,required=True); p.add_argument('--window',type=int,default=30); p.add_argument('--max-bad',type=float,default=.01); p.add_argument('--alpha',type=float,default=.01); a=p.parse_args()
    try: run(a.root,a.out,a.window,a.max_bad,a.alpha)
    except Exception as e:
        print(f'PIPELINE FAILED: {e}',file=sys.stderr); raise
if __name__=='__main__': main()
