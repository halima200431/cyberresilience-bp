"""Export autonome sans CDN, directement depuis les mesures des deux environnements."""
from pathlib import Path
import sys,html
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.science import DATA, COLORS, NAMES, read, summary, timeline, development
import pandas as pd

def table(df):
    return df.to_html(index=False,na_rep='—',float_format=lambda v:f'{v:.6g}',border=0)

def curve(d,key):
    svg='<svg viewBox="0 0 360 247" role="img"><title>'+key+'</title>'
    for i in range(5):
        a=i/4
        x,y=40+295*a,209-190*a
        svg+=f'<path d="M40 {y}H335 M{x} 19V209" stroke="#BDA892" opacity=".55"/><text x="{x}" y="225" text-anchor="middle">{a:g}</text><text x="32" y="{y+3}" text-anchor="end">{a:g}</text>'
    for i,(name,r) in enumerate(d['methods'].items()):
        if key not in r or name=='raw':continue
        points=' '.join(f'{40+x*295:.4f},{209-y*190:.4f}' for x,y in r[key])
        svg+=f'<polyline points="{points}" stroke="{COLORS[i % len(COLORS)]}" stroke-width="1.8" fill="none"><title>{html.escape(NAMES.get(name,name))}</title></polyline>'
    return svg+'</svg>'

def results(key):
    d=read(key)
    df=summary(d)
    df.to_csv(DATA/(key+'.csv'),index=False,encoding='utf-8-sig')
    s=table(df[['Méthode','TN','FP','FN','TP','accuracy','precision','rappel','F1','FPR']])
    s+=table(df[['Méthode','inference_ms_lot','ROC_AUC','PR_AUC']+(['FP_h','anticipés','manqués','paires','MTTD_s','gain_s','réduction'] if key=='reseau' else [])])
    s+='<div class="pair"><div>ROC · rappel selon le taux de faux positifs'+curve(d,'ROC')+'</div><div>Précision selon le rappel'+curve(d,'PR')+'</div></div>'
    s+=' '.join(f'<b style="border-bottom:4px solid {COLORS[i % len(COLORS)]}">{html.escape(NAMES.get(k,k))}</b> &nbsp;' for i,(k,r) in enumerate(d['methods'].items()) if 'ROC' in r and k!='raw')
    return s+'<p>Courbes échantillonnées. Aires calculées sur tous les scores bruts. Les règles binaires fournissent un seul point. Durées en ms par lot complet, hors transformation. Chaque ligne donne la matrice dans l’ordre TN, FP, FN, TP.</p>'

d=read('reseau')
t=timeline(d)
parts=['''<!doctype html><html lang="fr"><meta charset="utf-8"><title>RESILIX AI · Validation</title>
<style>body{max-width:1120px;margin:auto;background:#fffaf0;color:#50152b;font:16px/1.45 Segoe UI,sans-serif;padding:3vw}h1{font-size:2.35em;line-height:1.12}h2{border-top:3px solid #e0521d;padding-top:12px}small{letter-spacing:.16em;font-weight:700}table{font-size:13px;border-collapse:collapse;width:100%;margin:1em 0;font-variant-numeric:tabular-nums}td,th{text-align:right;padding:6px;border-bottom:1px solid #bda892}th:first-child,td:first-child{text-align:left}th{background:#8b1e45;color:white}.pair{display:grid;grid-template-columns:1fr 1fr;gap:2em;font-weight:600}svg{width:100%;font:10px Segoe UI;fill:#50152b}section{break-before:page}p{max-width:94ch}.bar{height:14px;background:#e0521d}article{display:grid;grid-template-columns:220px 1fr 70px;align-items:center;gap:1em;margin:8px 0}@media print{@page{size:A4 landscape;margin:10mm}body{font-size:12px;padding:0}table{font-size:10px}svg{height:215px}*{print-color-adjust:exact}}</style>
<small>RESILIX AI &nbsp; / &nbsp; 15 DÉCEMBRE 2026 &nbsp; / &nbsp; REJEU HISTORIQUE</small>
<h1>Sur deux scénarios, V8.1 devance la règle de 135 secondes en moyenne</h1>
<p>AIT-Netflow et AIT-Alerts · Fenêtres réseau actives de 30 s. Les deux scénarios ont déjà servi à des évaluations. La référence reproduit la règle scan ou web hors ligne. Aucun délai de collecte bancaire ne figure dans ces résultats.</p>
<h2>Délai moyen depuis le début annoté</h2>''']
for k,r in d['methods'].items():
    parts.append(f'<article>{NAMES[k]}<div class="bar" style="width:{r["MTTD_s"]/1.95:.3f}%"></div><b>{r["MTTD_s"]:g} s</b></article>')
for k in ('T1','T2','T3'):t[k]-=t.T0
t.T0=pd.to_datetime(t.T0,unit='s',utc=True)
t['gain_s']=t.T2-t.T1
parts.append('<h2>Chronologie · T0 en UTC, autres instants en secondes après T0</h2>'+table(t))
parts.append('''<p>T1 désigne la première priorité V8.1, T2 la première règle et T3 la phase critique. Réduction appariée de 69,23 %. Les 101 s entre alerte et approbation proviennent d’une simulation distincte. T4 à T7 et la durée de préparation du PCA restent inconnus ici. Le respect du RTO de 240 min reste à démontrer.</p>
<section><h2>Anticipation réseau · 31 110 fenêtres évaluées</h2><p>Quatre fenêtres de frontière exclues. V8.1 conserve ses priorités pendant 120 s. À rappel identique, ce maintien porte les fausses priorités de 4 à 28. FP/h utilise les heures actives hors cible.</p>'''+results('reseau')+'</section>')
parts.append('<section><h2>Validation par scénario · six plis de développement</h2>'+table(development()))
parts.append('''<p>Le rappel et le F1 restent sous les objectifs de 90 % et 72 %. La politique sélectionnée sur calibration seule varie selon le pli. Aucun réglage supplémentaire sur Wheeler et Wilson.</p>
<h2>Banque locale · recette du 15 décembre, couverture partielle</h2>''')
b=read('bank-1797305662')
parts.append(table(pd.DataFrame(b['event_to_index_latency']).T.rename_axis('source').reset_index()))
parts.append('''<p>Fenêtre de 03:34:30 UTC. Délai expérimental de 119,235 s, dont 101,708 s jusqu’au rapport du pipeline, 15,656 s jusqu’à l’audit, 1,848 s avant le calcul et 22,5 ms pour la transformation et l’inférence. Les délais événement → indexation recouvrent cette chronologie. La source Wazuh n’a fourni aucun événement sur cet intervalle.</p></section>
<section><h2>Classification DDoS · 44 617 flux Friday</h2><p>Partition historique par lignes. Les deux classes appartiennent à la même capture que l’entraînement. Aucune mesure indépendante de détection temporelle. Contrôle E0 séparé sur Monday, 329 faux positifs sur 527 188 flux bénins après exclusions.</p>'''+results('ddos')+'</section></html>')
(DATA/'soutenance.html').write_text(''.join(parts),encoding='utf8')
