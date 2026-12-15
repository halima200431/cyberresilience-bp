"""Diagnostic différentiel hors ligne. Aucune inférence ni entrée bancaire."""
import ipaddress
import json
import sys
from pathlib import Path
import pandas as pd
import numpy as np

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from demo_lab.sensors import rf_cicids_compat as compat, rf_bank_capture_v2 as cap

def compare():
    names=compat.rf.feature_names()
    raw=(compat.lab.STATE/'synthetic_single_flow.pcap').read_bytes()
    ref=(ROOT.parent/'CICFlowMeter/reference_output/synthetic_single_flow.pcap_Flow.csv').read_bytes()
    evidence=json.loads((ROOT/'docs/validation2026/rf_differences.json').read_text())
    if compat.rf.digest(ref)!=evidence['reference_sha256']:raise ValueError('reference changed')
    original,modern=compat.evaluate(raw,ref,names,compat.VERSION,evidence['pcap_sha256'])
    bank=ipaddress.IPv4Address('192.0.2.2').packed
    packets=[cap.decode(f,len(f),bank,1500,t) for t,f in compat.lab.frames(raw)]
    # FlowGenerator ends this connection after both directions have sent FIN.
    finished=set()
    for i,p in enumerate(packets):
        if p.flags & cap.FIN:finished.add(p.forward)
        if len(finished)==2:break
    if len(finished)!=2:raise ValueError('unverified closure')
    closed=packets[:i+1]
    row=cap.candidate_features(closed)
    def differences():
        return [name for j,name in enumerate(names) if name!=compat.DUP and not
                (row[j]==modern[j] if j in compat.v.INTEGER else compat.v.close(row[j],modern[j]))]
    result=dict(scope='SINGLE_SYNTHETIC_FIXTURE_ONLY',model_input_authorized=False,
                version=compat.VERSION,pcap_sha256=evidence['pcap_sha256'],reference_sha256=evidence['reference_sha256'],
                original_mismatches=original['different_features'],after_two_fin=differences(),
                missing=[compat.DUP],excluded_trailing_packets=len(packets)-len(closed))
    # BasicFlow.java uses integer division and counts directional PSH in firstPacket only.
    row[names.index('Down/Up Ratio')]=row[3]//row[2]
    for forward,label in [(True,'Fwd'),(False,'Bwd')]:
        row[names.index(label+' PSH Flags')]=int(closed[0].forward==forward and bool(closed[0].flags & cap.PSH))
    result['after_ratio_and_psh']=differences()
    # BasicFlow's short-flow convention only. No split and no recorded idle transition.
    if any(g>1000000 for g in cap.gaps(closed)):raise ValueError('outside short-flow audit')
    for j,name in enumerate(names):
        if name.startswith(('Subflow ','Active ')):
            row[j]=0  # explicit empty-summary output in BasicFlow, offline only
    result['after_modern_short_flow_conventions']=differences()
    # BasicFlow.firstPacket adds the initial payload to the global length
    # statistics once before branching and again inside the direction branch.
    lengths=[closed[0].payload]+[p.payload for p in closed]
    for name,value in [('Mean',np.mean(lengths)),('Std',np.std(lengths,ddof=1)),('Variance',np.var(lengths,ddof=1))]:
        row[names.index('Packet Length '+name)]=float(value)
    result['remaining_differences']=differences()
    result['modern_matching_columns']=len(names)-1-len(differences())
    return result

def check_partition(filename):
    f=ROOT.parent/'cyberresilience-bp/data/processed'/filename
    df=pd.read_csv(f)
    if list(df.drop(columns='Label'))!=compat.rf.feature_names():raise ValueError('order')
    nf=df['Total Fwd Packets']
    nb=df['Total Backward Packets']
    valid=nf>0
    ratio=df['Down/Up Ratio'][valid]
    return dict(sha256=compat.rf.digest(f.read_bytes()),rows=len(df),
                repeated_header_equal=int((df['Fwd Header Length']==df[compat.DUP]).sum()),
                ratio_evaluable=int(valid.sum()),
                integer_ratio_matches=int((ratio==nb[valid]//nf[valid]).sum()),
                real_ratio_matches=int(np.isclose(ratio,nb[valid]/nf[valid]).sum()),
                short_with_nonzero_subflow=int(((df['Flow Duration']<1000000)&(df['Subflow Fwd Packets']>0)).sum()),
                short_count=int((df['Flow Duration']<1000000).sum()))
if __name__=='__main__':
    r=compare()
    r['historical']={k:check_partition(k) for k in ('train.csv','test.csv')}
    print(r)
    (ROOT/'docs/validation2026/conventions_rf.json').write_text(json.dumps(r,indent=2),encoding='utf8')
