"""Résultats locaux du rejeu. Aucune opération de gestion de crise."""
from pathlib import Path
import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from app.components.charts import COLORS, show

DATA=Path(__file__).resolve().parents[1]/'docs/validation2026'
NAMES={'rules':'Règle scan / web','ai':'Gradient Boosting V8.1','raw':'V8.1 sans maintien','random_forest':'RF proactif V8',
       'boosting':'Boosting V8','lstm':'LSTM V8'}

def read(task):
    return json.loads((DATA/(task+'.json')).read_text(encoding='utf8'))

def observations(rows,now,threshold):
    # L'ordre des rapports peut différer de l'ordre des fenêtres.
    last=None
    trigger=None
    result=[]
    for r in sorted(rows,key=lambda x:x['window_end_utc']):
        end=pd.Timestamp(r['window_end_utc'])
        calc=pd.Timestamp(r['scored_utc'])
        delay=(calc-end).total_seconds()
        age=(now-end).total_seconds()
        fresh=0<=delay<=age<=180
        if not fresh or last is None or (end-last).total_seconds()!=30:
            trigger=None
        raw=r['score']>threshold
        if fresh and raw:
            trigger=end
        result.append(dict(r,age_s=round(age),recent=fresh,raw_threshold=raw,
                           prioritaire=fresh and trigger is not None and (end-trigger).total_seconds()<=120))
        last=end
    return result

def summary(d):
    return pd.DataFrame([{'Méthode':NAMES.get(k,k),**{a:b for a,b in r.items() if not isinstance(b,list)}}
                         for k,r in d['methods'].items()])

def curves(d,kind):
    fig=go.Figure()
    for i,(k,r) in enumerate(d['methods'].items()):
        if kind not in r or k=='raw':continue
        x,y=zip(*r[kind])
        fig.add_scatter(x=x,y=y,name=NAMES.get(k,k),mode='lines',line_color=COLORS[i % len(COLORS)])
    fig.update_xaxes(title='Taux de faux positifs' if kind=='ROC' else 'Rappel')
    fig.update_yaxes(title='Rappel' if kind=='ROC' else 'Précision')
    return fig

def timeline(d):
    base={o['scenario']:o['first_decision'] for o in d['methods']['rules']['episodes']}
    return pd.DataFrame([dict(Scénario=o['scenario'],T0=o['early_start'],T1=o['first_decision'],
                              T2=base[o['scenario']],T3=o['critical_start'],marge_s=o['margin_seconds'])
                         for o in d['methods']['ai']['episodes']])

def development():
    evidence=DATA.parents[1]/'ai/proactive_v81/evidence'
    rows=[]
    for label,file,key in [('Sélection agrégée','cv_selected','selected'),
                            ('Sélection sur calibration seule','calibration_only_cv','methods')]:
        src=json.loads((evidence/(file+'.json')).read_text(encoding='utf8'))[key]['ai']
        m,t=src['metrics'],src['timing']
        rows.append(dict(Protocole=label,précision=m['precision'],rappel=m['recall'],F1=m['f1'],
                         FP_h=m['workload'],paires=t['both'],MTTD_s=t['paired_ai_mttd'],règle_s=t['paired_rule_mttd']))
    return pd.DataFrame(rows)

def render():
    st.subheader('Validation scientifique · rejeu historique')
    task=st.radio('Tâche',['Anticipation réseau','Classification DDoS'],horizontal=True,key='benchmark_task')
    key='reseau' if task.startswith('Anticipation') else 'ddos'
    try:d=read(key)
    except (ValueError,OSError):
        st.warning('Résultats indisponibles. Relancer scripts/validation.py.');return
    df=summary(d)
    if key=='reseau':
        cols=st.columns(3)
        for col,label,value in zip(cols,['MTTD règles (rejeu)','MTTD V8.1 (rejeu)','Gain moyen apparié'],[d['methods']['rules']['MTTD_s'],d['methods']['ai']['MTTD_s'],d['methods']['ai']['gain_s']]):col.metric(label,f'{value:.0f} s')
        st.info('Deux épisodes appariés : résultat historique, non généralisable à la banque. La latence de disponibilité en direct est une mesure distincte.')
    if key=='reseau':
        st.write(f"AIT-Netflow et AIT-Alerts · Wheeler et Wilson déjà étudiés · {d['evaluated']} fenêtres évaluées sur {d['total']} actives. Quatre frontières exclues. Priorités après persistance pour V8.1. Règle reproduite hors ligne.")
        show(px.bar(df,x='MTTD_s',y='Méthode',orientation='h',text_auto=True,
                    labels={'MTTD_s':'Délai moyen apparié (s)'},color_discrete_sequence=COLORS),'mttd')
        t=timeline(d)
        for k in ['T0','T1','T2','T3']:
            t[k]=pd.to_datetime(t[k],unit='s',utc=True)
        st.dataframe(t,hide_index=True)
        st.write('UTC · T0 début annoté · T1 V8.1 · T2 règle · T3 phase critique. T4 à T7 non observés sur ces traces. Les 101 s de la simulation séparée mesurent l’approbation. Le respect du RTO reste à vérifier.')
        st.write('FP/h par heure active hors cible. La réduction est une fraction. Les délais logiques excluent la collecte et le calcul.')
        with st.expander('Banque · contrôles après redémarrage du 15 décembre'):
            try:
                review=read('controle_reprise')
                runs=[read('continu-1797307320'),read('continu-1797307414')]
                st.write('Six fenêtres de recette. Les délais de disponibilité ne mesurent pas le MTTD.')
                frame=pd.DataFrame([s for run in runs for s in run['scores']])
                st.dataframe(frame[['window_end_utc','close_to_pipeline_s','pipeline_to_audit_s','audit_to_transform_s',
                                    'transform_and_inference_ms','window_end_to_score_seconds']],hide_index=True)
                st.write('Dernier rapprochement de recette. Une fraction absente indique un dénominateur nul ou inconnu.')
                st.dataframe(pd.DataFrame(runs[-1]['delivery']).T)
                st.write(f"Wazuh · {review['wazuh']['identical_in_store']} alertes identiques au fichier du jour lors du contrôle distinct. Couverture exhaustive non certifiée.")
            except (OSError,KeyError,ValueError):st.write('Pièces de reprise indisponibles.')
        st.markdown('**Robustesse sur les six plis de développement**')
        st.write('Les objectifs de rappel et de F1 échouent sur les deux protocoles. La calibration seule sélectionne sa politique dans chaque pli. La sélection agrégée réutilise les validations.')
        try:st.dataframe(development(),hide_index=True)
        except (OSError,KeyError,ValueError):st.warning('Résultats de développement indisponibles.')
    else:
        st.write(f"Friday · {d['kept']} flux de test sur {d['test']}. Même capture que l’entraînement. {d['temporal_training_matches']} lignes horodatées recoupent l’entraînement. MTTD et FP/h indisponibles.")
        try:
            mon=read('monday')
            st.write(f"Monday · contrôle E0 sur trafic bénin · {mon['FP']} faux positifs sur {mon['scored']} flux hors recouvrement Friday ({mon['FPR']:.4%}). Aucun positif annoté pour calculer le rappel.")
        except (OSError,KeyError,ValueError):st.write('Contrôle Monday indisponible.')
    st.dataframe(df,hide_index=True)
    st.write('Matrices par méthode · TN et FP sur les négatifs, FN et TP sur les positifs. Inférence en ms pour le lot complet. Aires sur scores bruts, courbes échantillonnées.')
    for col,k in zip(st.columns(2),['ROC','PR']):
        with col:
            st.markdown('**'+('ROC' if k=='ROC' else 'Précision et rappel')+'**')
            show(curves(d,k),'validation_'+k,390)
    st.download_button('Exporter le tableau CSV',df.to_csv(index=False).encode('utf-8-sig'),file_name=key+'.csv')
    with st.expander('Sources et empreintes SHA-256'):
        st.json(d['sources'])
    with st.expander('Recette bancaire archivée · 15 décembre 2026'):
        try:
            if key=='reseau':
                bank=read('bank-1797305662')
                st.write('Expérience isolée, sans attribution à la requête. Couverture partielle. Aucun zéro certifié.')
                st.dataframe(pd.DataFrame(bank['event_to_index_latency']).T)
                st.dataframe(pd.DataFrame(bank['scores'])[['window_end_utc','scored_utc','close_to_pipeline_s',
                             'pipeline_to_audit_s','audit_to_transform_s','transform_and_inference_ms','window_end_to_score_seconds']],hide_index=True)
                comparison=[]
                for k,v in d['reference']['features'].items():
                    b=bank['bank_snapshot_active_distribution'][k]
                    comparison.append(dict(variable=k,médiane_AIT=v['p50'],p95_AIT=v['p95'],médiane_banque=b['p50'],p95_banque=b['p95']))
                st.write('Quatre fenêtres actives locales. Comparaison descriptive, sans preuve d’équivalence.')
                st.dataframe(pd.DataFrame(comparison),hide_index=True)
            else:
                bank=read('rf_capture')
                st.write(f"{bank['capture_end_utc']} · {bank['frames']} trames · {bank['scored_flows']} flux expérimentaux · {bank['batch_inference_ms']:.2f} ms")
                st.dataframe(pd.DataFrame(bank['scores']),hide_index=True)
                st.write('Trace synthétique distincte · 52 concordances, 25 écarts et une colonne absente.')
                st.write('Le diagnostic hors ligne reproduit les 77 valeurs modernes sur cette trace après adaptation. Les sous-flux historiques sont différents. Le contrôle bancaire suivant utilise la division entière pour Down/Up Ratio.')
                st.dataframe(pd.DataFrame(read('rf_reprise')['scores']),hide_index=True)
                st.dataframe(pd.DataFrame(read('rf_differences')['differences']),hide_index=True)
        except (KeyError,ValueError,OSError):
            st.warning('Pièces de recette incomplètes.')
