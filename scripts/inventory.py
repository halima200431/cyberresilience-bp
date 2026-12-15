"""Index des ressources de recherche. Aucun contenu de journal ou secret."""
import os, re, csv
from pathlib import Path

root = Path(__file__).resolve().parents[1]
out = root / 'docs/validation2026/inventaire.csv'
roles = dict.fromkeys('csv parquet npz npy arff pcap pcapng tsv'.split(),'données ou prédictions')
roles.update(dict.fromkeys('pt joblib keras h5 pkl onnx'.split(),'modèle ou transformation'))
roles.update(dict.fromkeys('json jsonl md png svg pdf'.split(),'résultat ou documentation'))
roles.update(zip(['ipynb','py','zip','7z','gz','ps1'],['notebook','source','archive','archive','archive','lanceur']))
with out.open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.writer(f)
    w.writerow(['chemin relatif à RESILIX_AI','provenance','rôle indicatif','version chemin','compatibilité','usage antérieur','test indépendant','octets'])
    for folder,dirs,files in os.walk(root.parent):
        folder=Path(folder)
        dirs[:]=sorted(d for d in dirs if not d.startswith('.') and d.lower() not in
                       {'node_modules','__pycache__','site-packages','comparators','validation2026','sessions','venv'})
        if folder==root.parent:
            for d in dirs:
                w.writerow([d+'/',d,'dossier','—','à vérifier','non déterminé','non établi',''])
        if folder.parent==root.parent and folder.name in ('cache','tools','environments'): dirs.clear()
        for name in sorted(files):
            p=folder/name
            role=roles.get(p.suffix[1:].lower())
            if not role or re.search('secret|token|password|credential|reviewers.local|passwd',name,re.I):continue
            path=p.relative_to(root.parent)
            s=path.as_posix()
            ver=re.search(r'(?i)(?:^|[_/.-])(v[0-9]+(?:_[0-9]+)?|e[0-9]+|zip[0-9]+[a-z0-9]*)',s)
            net='proactive_v81/' in s or ('proactive_v8/' in s and '/network/' in s)
            ref=name=='windows_scored.csv' and s.startswith('artifacts/proactive/')
            e0=s in ['cyberresilience-bp/data/processed/'+n+'.csv' for n in ['train','test']] or name=='Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv'
            ait=s.startswith(('datasets/PROACTIVE/AIT-Alerts/','datasets/PROACTIVE/AIT-Netflow/'))
            audit=s.startswith(('datasets/AIT_LDS_V1_1/','datasets/BOTS_V1/'))
            monday=name=='Monday-WorkingHours.pcap_ISCX.csv'
            known=net or e0 or ref or ait or audit or monday or s.startswith('artifacts/') or '/results/' in s
            if ait:role='annotations' if name=='labels.csv' else 'télémétrie originale AIT'
            if 'train.csv'==name:role='entraînement'
            if 'test.csv'==name:role='test historique'
            if 'comparison' in name:role='comparaison'
            if 'scored.csv' in name:role='fenêtres et scores'
            w.writerow([s,path.parts[0],role,ver[1] if ver else '—',
                        'V8.1 réseau' if net or ref or ait else 'E0 (projection requise si horodaté)' if e0 or monday else 'non établie',
                        'référence V3' if ref else 'Friday historique' if e0 else 'contrôle négatif E0' if monday else 'audit de compatibilité' if audit else 'calibration' if ait and 'wardbeck' in name else 'évaluation historique' if ait and name.startswith(('wheeler','wilson')) else 'construction V3' if ait else 'expérimentation archivée' if known else 'non déterminé',
                        'non' if known else 'non établi',p.stat().st_size])
