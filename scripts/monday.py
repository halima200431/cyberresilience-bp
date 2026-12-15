"""Contrôle E0, trafic négatif seulement. Aucune extrapolation à un incident."""
from validation import ROOT, OUT, digest
from demo_lab.sensors import rf_live as rf
import pandas as pd
import numpy as np
import json,time

def main():
    names=rf.feature_names()
    model=rf.load_model(ROOT,names)
    raw=ROOT.parent/'datasets/CICIDS2017/Monday-WorkingHours.pcap_ISCX.csv'
    data=ROOT.parent/'cyberresilience-bp/data/processed'
    def keys(df):
        return pd.util.hash_pandas_object(df[names].astype('float64'),index=False)
    known=pd.concat([keys(pd.read_csv(data/(name+'.csv'))) for name in ('train','test')])
    total=valid=overlap=fp=0
    seconds=0
    for chunk in pd.read_csv(raw,chunksize=30000,encoding='latin1',low_memory=False):
        total+=len(chunk)
        chunk.columns=chunk.columns.str.strip()
        if not chunk.Label.str.strip().eq('BENIGN').all():raise ValueError('Classe inattendue')
        if list(chunk[names])!=names:raise ValueError('Contrat E0')
        x=chunk[names].apply(pd.to_numeric,errors='coerce').replace([np.inf,-np.inf],np.nan).dropna()
        valid+=len(x)
        mask=keys(x).isin(known)
        overlap+=int(mask.sum())
        x=x[~mask]
        if len(x):
            start=time.perf_counter()
            pred=model.predict(x)
            seconds+=time.perf_counter()-start
            fp+=int(pred.sum())
    n=valid-overlap
    result=dict(scope='MONDAY_BENIGN_ONLY_REPEATED_FLOWS_RETAINED',sha256=digest(raw),model=rf.MODEL_SHA,
                total=total,finite=valid,friday_matches=overlap,scored=n,TN=n-fp,FP=fp,FPR=fp/n,
                coverage=n/total,inference_s=seconds)
    print(result)
    (OUT/'monday.json').write_text(json.dumps(result,indent=2),encoding='utf8')

if __name__=='__main__':main()
