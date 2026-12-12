"""Separate sensor contracts. Labels are evaluation-only; no sensor substitution."""
import collections as C, datetime as dt, hashlib, itertools, json, math, re, zipfile
from pathlib import PurePosixPath
import numpy as np
import proactive as p
import web_proactive as v6
HOSTS=('mail.cup.com','mail.spiral.com','mail.insect.com','mail.onion.com')
MD5='4573b78ca4909c259632a49a3a34211e'
SHA='f7664692259afe2b64e0b902cfe67dd7d7c1f8364f2f58f1f0b51332c68885b6'
WEB_BASE=('http_count','clients','max_requests_client','max_paths_client','paths','status_4xx','status_5xx','status_missing','get_count','post_count','max_destinations_client','max_ports_client')
SCAN=re.compile(r'\b(scan|scanning|nmap|nikto|wpscan|portscan|reconnaissance)\b',re.I)
WEB_RULE=re.compile(r'web attack|suspicious url|webshell|forbidden (file|directory)|web server [45]\d\d',re.I)
AP=re.compile(r'\[(\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]')
TOKEN=re.compile(r'^[A-Za-z0-9_.:+/-]{1,100}$')

def digest(path):
    a=hashlib.md5(); b=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(4*1024*1024),b''):a.update(block);b.update(block)
    return a.hexdigest(),b.hexdigest()

def inventory(z):
    result={}
    for m in z.infolist():
        if m.is_dir():continue
        parts=PurePosixPath(m.filename.replace('\\','/')).parts
        if '..' in parts or not parts or parts[0]=='/':raise ValueError('unsafe archive path')
        for i,k in enumerate(parts):
            if k.lower() in ('data','labels') and len(parts)>i+2:
                key=(k.lower(),'/'.join(parts[i+1:]))
                if key in result:raise ValueError('duplicate archive path')
                result[key]=m;break
    return result

def pairs(z,idx,rel):
    with z.open(idx['data',rel]) as f,z.open(idx['labels',rel]) as g:
        for n,(raw,lab) in enumerate(itertools.zip_longest(f,g),1):
            if raw is None or lab is None:raise ValueError(f'unpaired {rel}:{n}')
            labels=tuple(lab.decode('utf-8-sig').strip().split(','))
            labels=tuple(x.strip() for x in labels)
            if len(labels)!=2 or not all(TOKEN.fullmatch(x) for x in labels):raise ValueError(f'invalid label {rel}:{n}')
            yield raw.decode('utf-8'),labels

def utc(s):
    d=dt.datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None:raise ValueError('timestamp without timezone')
    t=d.timestamp()
    if not 946684800<=t<4102444800:raise ValueError('timestamp range')
    return t

def slot(t,step):return math.floor(t/step)*step

class HttpBucket:
    def __init__(self):
        self.c=C.Counter();self.clients=C.Counter();self.paths=set();self.by_path=C.defaultdict(set);self.dests=C.defaultdict(set);self.ports=C.defaultdict(set);self.rule=False
    def http(self,o):
        h=o.get('http') or {};client=o.get('src_ip');dest=o.get('dest_ip');port=o.get('dest_port');method=h.get('http_method')
        if not isinstance(client,str) or not client or not isinstance(dest,str) or not dest or port is None or not isinstance(method,str) or not method:raise ValueError('HTTP mandatory field missing')
        self.c['http_count']+=1;self.clients[client]+=1;self.dests[client].add(dest);self.ports[client].add(str(port))
        path=h.get('url')
        if isinstance(path,str) and path:
            # Only cardinality; no raw path or scanner identity in output.
            path=path.split('?',1)[0];self.paths.add(path);self.by_path[client].add(path)
        try: status=int(h.get('status'))
        except (TypeError,ValueError):status=0
        self.c['status_4xx']+=400<=status<500;self.c['status_5xx']+=500<=status<600;self.c['status_missing']+=not 100<=status<=599
        self.c['get_count']+=method.upper()=='GET';self.c['post_count']+=method.upper()=='POST'
    def alert(self,o):
        a=o.get('alert') or {};s=str(a.get('signature',''))+' '+str(a.get('category',''))
        self.rule |= bool(SCAN.search(s) or WEB_RULE.search(s))
    def values(self):
        m=lambda x:max(map(len,x.values()),default=0)
        return {**{k:self.c[k] for k in WEB_BASE},'clients':len(self.clients),'max_requests_client':max(self.clients.values(),default=0),'max_paths_client':m(self.by_path),'paths':len(self.paths),'max_destinations_client':m(self.dests),'max_ports_client':m(self.ports)}

def web_group(z,idx,host,step=10):
    buckets={}; labels=[C.defaultdict(set),C.defaultdict(set)]; phase_times=[C.defaultdict(list),C.defaultdict(list)];q=C.Counter()
    def mark(t,lab,eligible):
        for i,l in enumerate(lab):
            if l=='0':continue
            labels[i][slot(t,step)].add(l)
            if eligible and l in ('nikto','upload'):
                a=phase_times[i].setdefault(l,[t,t]);a[0]=min(a[0],t);a[1]=max(a[1],t)
    rel=f'{host}/suricata/eve.json'
    for raw,lab in pairs(z,idx,rel):
        o=json.loads(raw);kind=o.get('event_type');q['eve_lines']+=1
        if kind not in ('http','alert','dns','tls','fileinfo','stats','flow','ssh','smtp'):q['other_event_type']+=1
        t=utc(o['timestamp']);k=slot(t,step)
        # Closed flows never feed the fast branch; their delayed label timestamps do not define early boundaries.
        if kind!='flow':mark(t,lab,kind=='http')
        if kind in ('http','alert'):
            b=buckets.setdefault(k,HttpBucket());q[kind]+=1
            if kind=='http':
                b.http(o);q['http_url_present']+=bool((o.get('http') or {}).get('url'))
            else:b.alert(o);q['alert_signature_present']+=bool((o.get('alert') or {}).get('signature'))
    # Apache is a label/chronology cross-check, not a feature source (request time != emission).
    rel=f'{host}/apache2/{host}-access.log'
    for raw,lab in pairs(z,idx,rel):
        q['apache_lines']+=1;m=AP.search(raw)
        if not m:raise ValueError('Apache UTC timestamp missing: '+host)
        t=dt.datetime.strptime(m[1],'%d/%b/%Y:%H:%M:%S %z').timestamp();mark(t,lab,True)
    if not q['http'] or q['http_url_present']/q['http']<.95 or not q['alert'] or q['alert_signature_present']/q['alert']<.95:raise ValueError('missing HTTP URL or IDS signature coverage: '+host)
    if any(not {'nikto','upload'}<=set(t) for t in phase_times):raise ValueError('missing phase proxy: '+host)
    episodes=[(d['nikto'][0],d['upload'][0]) for d in phase_times]
    if any(a>=b for a,b in episodes):raise ValueError('invalid phase order')
    rows=[]
    for t,b in sorted(buckets.items()):
        def target(i):
            early,critical=episodes[i];ls=labels[i].get(t,set())
            if 'nikto' in ls:return 1 if t+step<critical and t+step>early else -1
            return 0
        rows.append(dict(scenario=host,start=t,end=t+step,**b.values(),rule=int(b.rule),target=target(0),target_alt=target(1),attack=int(bool(labels[0].get(t))),attack_alt=int(bool(labels[1].get(t)))))
    q.update(active_windows=len(rows),target_windows=sum(r['target']==1 for r in rows),alt_target_windows=sum(r['target_alt']==1 for r in rows),label_disagreements=sum(r['target']!=r['target_alt'] for r in rows))
    if not q['target_windows'] or not q['alt_target_windows']:raise ValueError('no observed positive windows: '+host)
    return rows,episodes,dict(q)

def old_data(root,v3):
    groups,phases,quality,manifest=v6.load(root,v3)
    episodes={s:v6.episode(phases[s])[:2] for s in groups}
    for rows in groups.values():
        for r in rows:r['rule']=int(r['scan_alerts']>0 or r['web_alerts']>0)
    return groups,episodes,quality,phases,manifest

def arrays(rows,base,step,branch,enhanced=True):
    if not rows or len({r['scenario'] for r in rows})!=1:raise ValueError('empty/mixed scenario')
    t=np.array([r['start'] for r in rows],dtype=np.int64);x=np.array([[r[k] for k in base] for r in rows],dtype=np.float32)
    if np.any(t%step) or np.any(np.diff(t)<=0) or any(r['end']-r['start']!=step for r in rows) or not np.isfinite(x).all() or np.any(x<0):raise ValueError('invalid feature windows')
    # No absolute time, IP, signature ID, URL or labels in feature vectors.
    i={k:j for j,k in enumerate(base)};parts=[np.log1p(x)];names=[k+'_log' for k in base]
    if enhanced:
        ratios=(('incomplete_tcp','flows'),('udp','flows'),('suricata','alerts'),('scan_alerts','alerts'),('web_alerts','alerts'),('max_client_ports','flows')) if branch=='network' else (('status_4xx','http_count'),('status_5xx','http_count'),('status_missing','http_count'),('paths','http_count'),('max_requests_client','http_count'),('max_paths_client','max_requests_client'))
        for a,b in ratios:parts.append((x[:,i[a]]/np.maximum(1,x[:,i[b]]))[:,None]);names.append(a+'_per_'+b)
        # Compare current value with previous five-minute observations, excluding current slot.
        left=np.searchsorted(t,t-300);cs=np.vstack([np.zeros(x.shape[1]),np.cumsum(x,axis=0,dtype=np.float64)]);past=(cs[:-1]-cs[left])/np.maximum(1,np.arange(len(t))-left)[:,None]
        parts.append(np.log1p(x)-np.log1p(past));names.extend(k+'_delta_past300' for k in base)
    current=np.column_stack(parts).astype(np.float32)
    # Masked sequence; missing slots are not observations or missing sensors.
    steps=300//step; q=t[:,None]-step*np.arange(steps-1,-1,-1)[None,:];j=np.searchsorted(t,q);safe=np.minimum(j,len(t)-1);mask=(j<len(t))&(t[safe]==q)
    seq=np.zeros((len(t),steps,current.shape[1]+1),dtype=np.float32);seq[:,:,:-1]=np.where(mask[:,:,None],current[safe],0);seq[:,:,-1]=mask
    flat=[current];fn=list(names)
    for w in (30,60,300):
        if w<=step:continue
        l=np.searchsorted(t,t+step-w);cs=np.vstack([np.zeros(x.shape[1]),np.cumsum(x,axis=0,dtype=np.float64)]);s=cs[1:]-cs[l]
        for k in base:
            if k.startswith('max_'):s[:,i[k]]=[x[a:b+1,i[k]].max() for b,a in enumerate(l)]
        flat.append(np.log1p(s));fn.extend(k+f'_trailing{w}' for k in base)
        flat.append(((np.arange(len(t))-l+1)/(w//step))[:,None]);fn.append(f'active_fraction{w}')
    return np.column_stack(flat).astype(np.float32),seq,fn
