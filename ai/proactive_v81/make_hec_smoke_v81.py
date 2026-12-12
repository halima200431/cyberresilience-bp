"""Generate a small, explicitly synthetic score batch with the frozen model."""
import argparse
import csv
import time
from pathlib import Path
from inference_v81 import FIELDS, run_replay

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', required=True, type=Path)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    base = int(time.time()) // 30 * 30 - 600
    path = args.out / 'synthetic_windows.csv'
    with path.open('x', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for n in range(20):
            r = {k: 0 for k in FIELDS[3:]}
            r.update(scenario='synthetic_hec_smoke', start=base+n*30, end=base+(n+1)*30,
                     flows=100+n*7, incomplete_tcp=5+n%4, max_client_targets=2+n%3,
                     max_client_ports=3+n%5)
            w.writerow(r)
    print('V8.1 SCORED:', run_replay(path, args.out / 'scores.jsonl'))
