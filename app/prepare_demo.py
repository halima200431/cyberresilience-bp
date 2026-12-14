"""Prepare small historical demo inputs; no synthetic attack traffic or retraining."""
import argparse
import csv
import json
from pathlib import Path
from app.integration import FEATURES, historical_records, read_rf_csv


def rf_sample(source, out):
    """Select first labeled benign/DDoS examples; labels only select demo, not inference."""
    found={}
    with Path(source).open(encoding='utf-8-sig',newline='') as handle:
        reader=csv.DictReader(handle)
        if set(reader.fieldnames or []) != set(FEATURES)|{'Label'}:
            raise ValueError('Expected processed E0 test.csv with exact columns and Label')
        for row in reader:
            label=str(row['Label']).strip()
            cls={'0':'benign','1':'ddos','BENIGN':'benign','DDoS':'ddos'}.get(label)
            if cls and cls not in found:
                found[cls]={name:row[name] for name in FEATURES}
            if len(found)==2: break
    if len(found)!=2: raise ValueError('Both historical classes required')
    out=Path(out); out.mkdir(parents=True,exist_ok=False)
    for cls,row in found.items():
        path=out/f'rf_{cls}.csv'
        with path.open('x',encoding='utf-8',newline='') as f:
            w=csv.DictWriter(f,fieldnames=FEATURES); w.writeheader(); w.writerow(row)
        read_rf_csv(path.read_bytes())
    return found


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='mode',required=True)
    rf=sub.add_parser('rf');rf.add_argument('--source',type=Path,required=True);rf.add_argument('--out',type=Path,required=True)
    web=sub.add_parser('web');web.add_argument('--scenario',choices=['wheeler','wilson'],required=True);web.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    if a.mode=='rf':
        rf_sample(a.source,a.out);print('Two labeled historical examples selected; no performance claim.')
    else:
        records=historical_records(a.scenario)
        with a.out.open('x',encoding='utf-8') as f:
            for record in records: f.write(json.dumps(record,allow_nan=False)+'\n')
        print(f'{len(records)} existing historical scores; not new inference.')

if __name__=='__main__':main()
