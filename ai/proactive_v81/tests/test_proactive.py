import csv, io, json, math, tempfile, unittest, zipfile
from pathlib import Path
import proactive as p

T=1642500000
# Exact header copied from the user's real UDP failure; values below are synthetic.
UDP_HEADER='#c_ip:1,c_port:2,c_first_abs:3,c_durat:4,c_bytes_all:5,c_pkts_all:6,c_isint:7,c_iscrypto:8,c_type:9,s_ip:10,s_port:11,s_first_abs:12,s_durat:13,s_bytes_all:14,s_pkts_all:15,s_isint:16,s_iscrypto:17,s_type:18,fqdn:19,timestamp,rounded_timestamp,role_cli,ipv4_address_cli,network_cli,role_serv,ipv4_address_serv,network_serv,label'.split(',')

def udp_row(t=T, client_duration=5, server_start=1, server_duration=4, client_packets=2, server_packets=2):
    r=dict.fromkeys(UDP_HEADER,'')
    r.update({'#c_ip:1':'10.0.0.1','s_ip:10':'10.0.0.2','s_port:11':'53','c_first_abs:3':str(t*1000),'c_durat:4':str(client_duration),'c_pkts_all:6':str(client_packets),'s_first_abs:12':str((t+server_start)*1000) if server_packets else '0','s_durat:13':str(server_duration) if server_packets else '-1','s_pkts_all:15':str(server_packets),'timestamp':str(t),'label':'benign'})
    return r

def csv_text(header,rows):
    f=io.StringIO(); w=csv.writer(f); w.writerow(header); w.writerows(rows); return f.getvalue()

def make_fixture(root):
    f=root/'AIT-Netflow'; a=root/'AIT-Alerts'; f.mkdir(parents=True); a.mkdir()
    phases=[]
    with zipfile.ZipFile(a/'ait_ads.zip','w',compression=zipfile.ZIP_DEFLATED) as az:
        for s in p.SCENARIOS:
            phases += [[s,'network_scans',T+3600,T+3660],[s,'webshell',T+3720,T+3780],[s,'false_positive_test',T+3900,T+3960]]
            with zipfile.ZipFile(f/f'{s}_netflows.zip','w') as z:
                for name in p.FLOW_FILES:
                    udp=name.startswith('udp'); hdr=['#c_ip:1','s_ip:10','s_port:11','c_first_abs:3','c_last_abs:4'] if udp else ['#15#c_ip:1','s_ip:15','s_port:16','first:29','last:30']
                    rows=[['10.0.0.1','10.0.0.2',80,(T+i*30)*1000,(T+i*30+5)*1000] for i in range(141)]
                    if udp:
                        hdr=UDP_HEADER; rows=[[udp_row(T+i*30)[k] for k in hdr] for i in range(141)]
                    if s in p.TEST and name=='tcp_complete.csv': rows += [['10.0.0.1',f'10.0.1.{j}',j,(T+3601)*1000,(T+3602)*1000] for j in range(1,50)]
                    z.writestr(f'{s}_netflows/{name}',csv_text(hdr,rows))
            for kind in ('wazuh','aminer'):
                records=[]
                for i in range(141):
                    t=T+i*30+5
                    r={'@timestamp':p.dt.datetime.fromtimestamp(t,p.dt.timezone.utc).isoformat(),'id':'1687331600.2','rule':{'description':'normal','level':3}} if kind=='wazuh' else {'LogData':{'DetectionTimestamp':[t]},'AnalysisComponent':{'AnalysisComponentName':'normal'}}
                    records.append(json.dumps(r))
                az.writestr(f'ait_ads/{s}_{kind}.json','\n'.join(records))
    (a/'labels.csv').write_text(csv_text(['scenario','attack','start','end'],phases),encoding='utf-8')

class Tests(unittest.TestCase):
    def test_epoch_units(self):
        for x in (T,T*1000,T*1000000,T*1000000000): self.assertEqual(p.epoch(x),T)
    def test_epoch_timezone(self): self.assertEqual(p.epoch('2022-01-18T12:40:00+00:00'),1642509600)
    def test_epoch_bad(self):
        for x in ('nan',None,0,'2022-01-01T00:00:00'):
            with self.assertRaises(ValueError): p.epoch(x)
    def test_header(self): self.assertEqual(p.colname('#15#c_ip:1'),'c_ip')
    def test_tcp_end(self):
        row={'#15#c_ip:1':'a','s_ip:15':'b','s_port:16':'443','first:29':T*1000,'last:30':(T+60)*1000,'label':'attack'}
        self.assertEqual(p.flow_event(row,p.flow_schema(row,'tcp_complete.csv'),'tcp_complete.csv')[0],T+60)
    def test_udp_end(self):
        row={'#c_ip:1':'a','s_ip:10':'b','s_port:11':'53','c_first_abs:3':T*1000,'c_last_abs:4':(T+5)*1000,'s_last_abs:13':(T+7)*1000}
        self.assertEqual(p.flow_event(row,p.flow_schema(row,'udp_complete.csv'),'udp_complete.csv')[0],T+7)
    def test_real_udp_header_and_seconds(self):
        row=udp_row(client_duration=2.25,server_start=1,server_duration=7.5)
        e=p.flow_event(row,p.flow_schema(UDP_HEADER,'udp_complete.csv'),'udp_complete.csv')
        self.assertEqual(e[0],T+8.5)
    def test_udp_unanswered(self):
        row=udp_row(client_duration=0,server_packets=0)
        self.assertEqual(p.flow_event(row,p.flow_schema(UDP_HEADER,'udp_complete.csv'),'udp_complete.csv')[0],T)
    def test_udp_server_only(self):
        row=udp_row(client_packets=0,server_start=2,server_duration=3)
        row['c_first_abs:3']='0'; row['c_durat:4']='-1'
        self.assertEqual(p.flow_event(row,p.flow_schema(UDP_HEADER,'udp_complete.csv'),'udp_complete.csv')[0],T+5)
    def test_udp_bad_duration(self):
        for d in ('-1','nan','inf',''):
            row=udp_row(client_duration=d)
            with self.assertRaises(ValueError): p.flow_event(row,p.flow_schema(UDP_HEADER,'udp_complete.csv'),'udp_complete.csv')
    def test_udp_no_packets(self):
        row=udp_row(client_packets=0,server_packets=0)
        with self.assertRaises(ValueError): p.flow_event(row,p.flow_schema(UDP_HEADER,'udp_complete.csv'),'udp_complete.csv')
    def test_udp_missing_direction_column(self):
        with self.assertRaises(ValueError): p.flow_schema([k for k in UDP_HEADER if k!='s_durat:13'],'udp_complete.csv')
    def test_preflight_all_sources(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'data'; out=Path(d)/'out'; out.mkdir(); make_fixture(root)
            r=p.preflight(root,out,5)
            self.assertEqual(len(r['files']),40); self.assertEqual(r['status'],'passed')
            self.assertEqual(r['files']['fox/udp_complete.csv']['schema']['mode'],'udp_duration_seconds')
            self.assertEqual(r['files']['wilson/wilson_aminer.json']['accepted'],5)
    def test_preflight_reports_multiple_failures(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'data'; out=Path(d)/'out'; out.mkdir(); make_fixture(root)
            for scenario in ('fox','wilson'):
                path=root/'AIT-Netflow'/f'{scenario}_netflows.zip'
                with zipfile.ZipFile(path,'w') as z:
                    for name in p.FLOW_FILES: z.writestr(name,'bad,header\n1,2\n')
            with self.assertRaises(ValueError): p.preflight(root,out,5)
            r=json.loads((out/'schema_report.json').read_text()); self.assertEqual(r['status'],'failed'); self.assertEqual(len(r['errors']),6)
            self.assertIn('harrison/udp_complete.csv',r['files'])
    def test_udp_label_not_used(self):
        row=udp_row(); schema=p.flow_schema(UDP_HEADER,'udp_complete.csv')
        self.assertEqual(p.flow_event(row,schema,'udp_complete.csv'),p.flow_event({**row,'label':'attack'},schema,'udp_complete.csv'))
    def test_no_start_fallback(self):
        with self.assertRaises(ValueError): p.flow_schema(['first:29','c_ip','s_ip','s_port'],'tcp_complete.csv')
    def test_wazuh_original_time(self):
        e=p.alert_event({'@timestamp':'2022-01-18T10:00:00Z','id':'1687331600.5','rule':{'description':'Suricata: Nmap scan','level':12}},'wazuh')
        self.assertEqual(e[:3],(T,'suricata',12)); self.assertTrue(e[3])
    def test_aminer_detection_time(self):
        e=p.alert_event({'LogData':{'DetectionTimestamp':[T,T+5],'Timestamps':[T-5]},'AnalysisComponent':{'AnalysisComponentName':'Authentication failed'}},'aminer')
        self.assertEqual(e[0],T+5); self.assertTrue(e[4])
    def test_flow_features(self):
        b=p.Bucket(); b.flow((T,'a','b',80,'tcp_complete.csv')); b.flow((T,'a','c',443,'tcp_nocomplete.csv')); b.flow((T,'z','c',53,'udp_complete.csv'))
        self.assertEqual(b.features()['max_client_targets'],2); self.assertEqual(b.features()['incomplete_tcp'],1); self.assertEqual(b.features()['udp'],1)
    def test_half_open_labels(self):
        self.assertEqual(p.phase_flags(0,30,[(30,40,'webshell')]),([],False)); self.assertEqual(p.phase_flags(30,40,[(30,40,'false_positive_test')]),([],True))
    def test_split_isolation(self):
        self.assertEqual(set(p.TRAIN)|set(p.VALID)|set(p.TEST),set(p.SCENARIOS)); self.assertFalse(set(p.TRAIN)&set(p.TEST)); self.assertFalse(set(p.VALID)&set(p.TEST))
    def test_model_no_label_leak(self):
        rows=[dict.fromkeys(p.FEATURES,1) for _ in range(20)]; m=p.fit(rows)
        x={**rows[0],'attack':1,'scenario':'fox'}; y={**x,'attack':0,'scenario':'wilson'}
        self.assertEqual(p.score(x,m),p.score(y,m)); self.assertGreater(p.score({**x,'flows':100},m)[0],p.score(x,m)[0])
    def test_calibration_strict_ties(self): self.assertEqual(sum(v>p.quantile([0]*99+[1],.99) for v in [0]*99+[1]),1)
    def test_archive_missing(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z: z.writestr('a','x')
        with zipfile.ZipFile(b) as z:
            with self.assertRaises(ValueError): p.members(z,['b'])
    def test_early_opportunity(self):
        rows=[{'scenario':'fox','start':100,'end':130,'priority':1,'attack':1,'false_positive_test':0}]
        q={'fox':{'common_span':[0,500]}}; ps={'fox':[(90,140,'network_scans'),(160,180,'webshell')]}
        self.assertEqual(p.evaluate(rows,ps,q)['intervention_opportunities'][0]['lead_seconds'],30)
        ps['fox'][1]=(130,180,'webshell'); self.assertIsNone(p.evaluate(rows,ps,q)['intervention_opportunities'][0]['lead_seconds'])
    def test_earlier_exfiltration_not_reordered(self):
        rows=[{'scenario':'fox','start':100,'end':130,'priority':1,'attack':1,'false_positive_test':0}]
        q={'fox':{'common_span':[0,500]}}
        ps={'fox':[(20,40,'dnsteal'),(90,140,'network_scans'),(160,180,'webshell')]}
        r=p.evaluate(rows,ps,q)['intervention_opportunities'][0]
        self.assertTrue(r['eligible']); self.assertEqual(r['lead_seconds'],30)
        self.assertEqual(r['critical_phase'],'webshell'); self.assertEqual(len(r['earlier_critical_phases']),1)
    def test_gap_not_counted_as_recon(self):
        rows=[{'scenario':'fox','start':130,'end':160,'priority':1,'attack':0,'false_positive_test':0}]
        q={'fox':{'common_span':[0,500]}}
        ps={'fox':[(90,110,'network_scans'),(180,190,'webshell')]}
        r=p.evaluate(rows,ps,q)['intervention_opportunities'][0]
        self.assertTrue(r['eligible']); self.assertIsNone(r['lead_seconds'])
    def test_e2e(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'data'; out=Path(d)/'out'; make_fixture(root); report=p.run(root,out)
            self.assertEqual(report['status'],'complete'); self.assertEqual(report['test']['opportunity_coverage'],1)
            self.assertEqual(len(json.loads((out/'manifest.json').read_text())),10)
            e=json.loads((out/'splunk_events.jsonl').read_text().splitlines()[0])['event']; self.assertNotIn('attack',e); self.assertNotIn('phases',e); self.assertEqual(e['action_mode'],'human_review')
            self.assertTrue((out/'model.json').exists())
    def test_missing_data_fails(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError): p.run(Path(d),Path(d)/'out')
if __name__=='__main__': unittest.main()
