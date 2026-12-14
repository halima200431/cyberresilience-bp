"""Local RESILIX BANK native sensor audit; partial observations, never live scores."""
import argparse, collections, csv, datetime, json, re
from pathlib import Path
import proactive as p

NATIVE = {'tcp_complete.csv':'log_tcp_complete','tcp_nocomplete.csv':'log_tcp_nocomplete','udp_complete.csv':'log_udp_complete'}

def audit(runtime, export, out):
    runtime, export, out = map(Path,(runtime,export,out))
    out.mkdir(parents=True,exist_ok=False)
    counts=collections.Counter(); issues=collections.Counter(); buckets={}; seen=set(); sources=collections.Counter()
    def record(e, name, raw, alert=False):
        key=(name,raw)
        if key in seen:
            issues['duplicate_'+name]+=1; return
        seen.add(key)
        start=int(e[0])//30*30
        b=buckets.setdefault(start,p.Bucket())
        (b.alert if alert else b.flow)(e); counts[name]+=1
    for kind, basename in NATIVE.items():
        files=sorted((runtime/'tstat').rglob(basename)); sources[kind]=len(files)
        if not files: issues['missing_'+kind]+=1
        for f in files:
            header=None
            # Read only complete lines; a file can still be written by Tstat.
            with f.open(encoding='utf-8-sig') as stream:
                for line in stream:
                    if not line.endswith('\n'):
                        issues['partial_'+kind]+=1; continue
                    line=line.strip()
                    if not line: continue
                    if line.startswith('#'):
                        if re.search(r'c_ip:\d+',line): header=line.split()
                        continue
                    if header is None:
                        issues['header_missing_'+kind]+=1; continue
                    try:
                        row=line.split()
                        if len(row)!=len(header): raise ValueError('wrong column count')
                        e=p.flow_event(dict(zip(header,row)),p.flow_schema(header,kind),kind)
                        record(e,kind,line)
                    except (ValueError,KeyError,TypeError,OverflowError): issues['invalid_'+kind]+=1
            if header is None: issues['no_header_'+kind]+=1
    f=export/'wazuh_native.jsonl'
    if not f.is_file(): issues['missing_wazuh']+=1
    else:
        for line in f.read_text(encoding='utf-8-sig').splitlines():
            if not line.strip(): continue
            try:
                obj=json.loads(line); desc=obj['rule']['description']; data=obj.get('data') or {}
                if desc.startswith('Suricata:') and ('truncat' in desc.lower()):
                    issues['suricata_capture_truncation']+=1
                if not (obj.get('@timestamp') or data.get('timestamp')):
                    issues['wazuh_missing_original_time']+=1; continue
                e=p.alert_event(obj,'wazuh')
                record(e,'wazuh',json.dumps(obj,sort_keys=True),True)
            except (ValueError,KeyError,TypeError,OverflowError): issues['invalid_wazuh']+=1
    f=export/'aminer_native.log'
    if not f.is_file(): issues['missing_aminer']+=1
    else:
        decoder=json.JSONDecoder(); text=f.read_text(encoding='utf-8-sig'); pos=0
        while pos<len(text):
            # Only top-level pretty-printed JSON records; startup text is not an alert.
            m=re.search(r'(?m)^\{',text[pos:])
            if not m: break
            pos+=m.start()
            try: obj,end=decoder.raw_decode(text,pos)
            except ValueError: issues['aminer_unparsed_record']+=1; break
            pos=end
            try:
                component=obj['AnalysisComponent']
                if component.get('TrainingMode') is not False:
                    issues['aminer_training_or_unknown']+=1; continue
                e=p.alert_event(obj,'aminer')
                record(e,'aminer',json.dumps(obj,sort_keys=True),True)
            except (ValueError,KeyError,TypeError,OverflowError): issues['invalid_aminer']+=1
    # Partial coverage, including technical Suricata alerts as the original model would.
    # No sealing, scores, alert delivery or claims that absent observations are true zeroes.
    with (out/'partial_windows.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['start','end','coverage',*p.FEATURES]); w.writeheader()
        for start,b in sorted(buckets.items()):
            w.writerow({'start':start,'end':start+30,'coverage':'UNVERIFIED_PARTIAL',**b.features()})
    report={'status':'NOT_READY_FOR_LIVE_SCORING','coverage':'UNVERIFIED_PARTIAL','counts':dict(counts),'issues':dict(issues),'tstat_files':dict(sources),'partial_windows':len(buckets),'note':'Zero in partial window is not proof of source availability. Technical Suricata alerts retained for original feature parity; AMiner training excluded. No scores generated.'}
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--runtime',type=Path,required=True);ap.add_argument('--export',type=Path,required=True);ap.add_argument('--out',type=Path,required=True)
    args=ap.parse_args(); print(json.dumps(audit(args.runtime,args.export,args.out),indent=2))
if __name__=='__main__':main()
