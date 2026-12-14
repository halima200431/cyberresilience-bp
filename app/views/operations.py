"""Read-only operational views over existing contracts."""
import json
import os
from urllib.parse import quote,urlsplit
import pandas as pd
import plotly.express as px
import streamlit as st
from app.integration import ROOT,REPORT
from app.components.ui import data_table,metrics
from app.components.identity import section,timeline
from app.components.charts import show,bars,COLORS,risk_position
from app.integration import APIError
from app.components.identity import navigate
from app.views.continuity import render_exercise

def history():
    report=json.loads(REPORT.read_text(encoding='utf-8-sig'))
    return report['methods']['ai']['timing']

def safe_history():
    try:
        return history()
    except (OSError,KeyError,ValueError,TypeError):
        return None


def home_metrics(available):
    t=safe_history()
    metrics([('MTTD V8.1 · historique',f"{t['paired_ai_mttd']:.0f} s" if t else '—'),('Gain MTTD · historique',f"{t['reduction']:.2%}" if t else '—'),('Référence · hors ligne',f"{t['paired_rule_mttd']:.0f} s" if t else '—'),('FastAPI · lecture','Confirmée' if available else 'Non confirmée')])
    st.caption('Source MTTD : rapport versionné V8.1 ; résultats historiques, pas une mesure live. L’état FastAPI ne prouve pas la disponibilité des autres services.')


def read_list(api,path,**params):
    if api is None:return None
    try:
        rows=api.get(path,**params)
        if not isinstance(rows,list):raise ValueError('format')
        return rows
    except (APIError,ValueError):
        st.caption('Lecture non confirmée pour '+path+' ; aucun compteur supposé.')
        return None


def overview(api,alerts,available=True):
    detections=read_list(api,'/api/v1/dashboard/detections',limit=100) if available else None
    incidents=read_list(api,'/api/v1/dashboard/incidents',limit=100) if available else None
    stored=read_list(api,'/api/v1/surveillance',limit=100,offset=0) if available else None
    section('02 / SITUATION','Votre périmètre opérationnel','Les compteurs décrivent les données chargées, jamais un total global extrapolé.')
    metrics([('Alertes qualifiées',len(alerts) if available else '—'),('Détections RF · max 100',len(detections) if detections is not None else '—'),('Incidents · max 100',len(incidents) if incidents is not None else '—'),('Critiques · page chargée',sum(i.get('severity')=='critical' for i in incidents) if incidents is not None else '—')])
    metrics([('Fenêtres V8.1 · max 100',len(stored) if stored is not None else '—'),('Priorités V8.1 · page',sum(bool(x['score']['priority']) for x in stored) if stored is not None else '—')])
    left,right=st.columns([1.7,1])
    with left:
        section('SIGNAL INTELLIGENCE','Activité des alertes','Horodatages d’origine · données chargées')
        if alerts and all('timestamp' in a for a in alerts):
            frame=pd.DataFrame(alerts);frame['timestamp']=pd.to_datetime(frame['timestamp'],errors='coerce',utc=True)
            counts=frame.dropna(subset=['timestamp']).set_index('timestamp').resample('h').size().rename('Alertes').reset_index()
            if not counts.empty:show(px.area(counts,x='timestamp',y='Alertes',color_discrete_sequence=COLORS),'activity')
            else:st.info('Aucun horodatage exploitable dans cette page.')
        else:st.info('Aucune courbe disponible sans observations. Aucun signal synthétique ajouté.')
    with right:
        section('INCIDENT INTELLIGENCE','Répartition par gravité','Incidents effectivement persistés')
        if incidents:
            counts=pd.DataFrame(incidents)['severity'].value_counts().rename_axis('Gravité').reset_index(name='Incidents')
            show(px.pie(counts,names='Gravité',values='Incidents',hole=.72,color_discrete_sequence=COLORS),'severity')
        else:st.info('La répartition apparaîtra après lecture d’incidents.')
    if detections:
        section('RANDOM FOREST E0','Distribution des prédictions','Sur la page chargée uniquement')
        counts=pd.DataFrame(detections)['predicted_label'].value_counts().rename_axis('Prédiction').reset_index(name='Résultats')
        bars(counts,'Prédiction','Résultats','predictions')
    if stored:
        from app.components.charts import scores as score_chart
        frame=pd.DataFrame([x['score'] for x in stored]);frame['window_end']=pd.to_datetime(frame['window_end'],errors='coerce',utc=True)
        section('V8.1','Surveillance proactive','Fenêtres réellement chargées ; priorité ≠ incident confirmé.')
        for i,(scenario,group) in enumerate(frame.groupby('scenario')):
            st.caption(str(scenario));score_chart(group.sort_values('window_end'),key=f'overview_scores_{i}')
    st.button('Ouvrir IA & SOC →',on_click=navigate,args=('IA & SOC','Surveillance SOC'),key='overview_soc')
    section('03 / DÉCISION','Dossiers de crise et chaîne de preuves','Une alerte ou une priorité ne constitue pas automatiquement un incident.')
    data_table(incidents or [],key='overview_incidents')
    if incidents:
        selected=st.selectbox('Dossier de crise à examiner',[r['incident_id'] for r in incidents],key='overview_case')
        try:
            state=api.get('/api/v1/incidents/'+quote(selected,safe='')+'/status')
            evaluation=api.get('/api/v1/dashboard/incidents/'+quote(selected,safe='')+'/evaluation')
            ctx=evaluation['context'];dec=evaluation['opa_decision']
            timeline([('Détection','Non établie par ce dossier'),('Qualification SOC','Alerte référencée'),('GRC / BIA','Snapshot disponible'),('OPA','Décision persistée'),('SOAR',state.get('dispatch_status','Inconnu')),('Revue humaine',(state.get('decision') or {}).get('decision','Non enregistrée')),('Continuité','Non exécutée')])
            a,b=st.columns(2,gap='large')
            with a:
                section('GRC / BIA','Position du risque','Évaluation persistée, pas de cotation arbitraire.')
                risk_position(evaluation.get('assessment',{}),'overview_risk')
                metrics([('Score inhérent',ctx.get('risk_score','—')),('Risque',ctx.get('risk_id','—'))])
                metrics([('RTO (min)',ctx.get('rto_minutes','—')),('RPO (min)',ctx.get('rpo_minutes','—'))])
            with b:
                section('OPA / SOAR','Décision et suivi','Aucune écriture déclenchée depuis l’Overview.')
                metrics([('Classification',dec.get('classification','—')),('Workflow',state.get('workflow_status','—'))])
                st.write('Escalade recommandée :', 'Oui' if dec.get('escalation_required') is True else 'Non' if dec.get('escalation_required') is False else 'Non confirmée')
                st.write('Exécution autorisée :','Non' if dec.get('execution_allowed') is False else 'État à vérifier')
                st.write('Revue humaine :',(state.get('decision') or {}).get('decision','Non enregistrée'))
                st.caption('ACK ≠ approbation humaine. Aucune exécution réelle n’est déclenchée.')
                with st.expander('Justification et provenance'):
                    st.json(dec);st.json(state)
        except (APIError,ValueError,KeyError,TypeError):st.warning('Snapshot ou état du dossier non confirmé.')
    else:st.info('GRC, OPA et SOAR : aucun dossier persisté chargé. Les vues détaillées restent disponibles.')
    a,b,c=st.columns(3)
    a.button('Dossiers →',on_click=navigate,args=('Incidents','Dossiers & corrélation'),key='overview_cases',use_container_width=True)
    b.button('GRC & OPA →',on_click=navigate,args=('GRC & OPA','Évaluation GRC / BIA'),key='overview_grc',use_container_width=True)
    c.button('Revue humaine →',on_click=navigate,args=('Incidents','SOAR & revue humaine'),key='overview_soar',use_container_width=True)
    section('04 / RÉSILIENCE','Une anticipation mesurée, un impact à simuler.','Résultats expérimentaux historiques · source versionnée V8.1 · aucun gain bancaire réel déduit')
    t=safe_history()
    if t:
        metrics([('MTTD règles · historique',f"{t['paired_rule_mttd']:.0f} s"),('MTTD V8.1 · historique',f"{t['paired_ai_mttd']:.0f} s"),('Réduction historique',f"{t['reduction']:.2%}")])
        bars(pd.DataFrame({'Approche':['V8.1','Règles hors ligne'],'MTTD (s)':[t['paired_ai_mttd'],t['paired_rule_mttd']]}),'Approche','MTTD (s)','overview_mttd')
        with st.expander('Simulateur de continuité · hypothèses partagées',expanded=True):
            if available:render_exercise(api,t,'overview')
            else:st.info('Le calcul connecté nécessite le RTO BIA authentifié. Aucun objectif métier n’est inventé.')
    else:st.info('Rapport historique non disponible ; aucune valeur substituée.')
    st.button('Explorer la continuité →',on_click=navigate,args=('Continuité',None),key='overview_continuity')
    section('05 / ÉCOSYSTÈME','Santé et provenance','Disponibilité par lecture confirmée, sans déduire celle des dépendances.')
    data_table([{'Composant':'FastAPI / accès','État':'Lecture confirmée' if available else 'Non confirmé'},{'Composant':'Splunk','État':'Non vérifié'},{'Composant':'OPA','État':'Non vérifié'},{'Composant':'n8n','État':'Non vérifié'},{'Composant':'RESILIX BANK','État':'Non vérifié'}],key='services')
    st.caption('Une réponse de FastAPI ne prouve pas la disponibilité de ses dépendances. Source MTTD : ai/proactive_v81/evidence/test_report.json.')

def incidents(api):
    offset=st.number_input('Offset incidents',min_value=0,step=100,value=0)
    rows=api.get('/api/v1/dashboard/incidents',limit=100,offset=int(offset))
    st.caption('Page de 100 incidents maximum ; augmenter l’offset pour consulter la suite.')
    data_table(rows,key='incidents')
    if not rows:return
    selected=st.selectbox('Dossier incident',[r['incident_id'] for r in rows]);incident=next(r for r in rows if r['incident_id']==selected);key=quote(selected,safe='')
    state=api.get('/api/v1/incidents/'+key+'/status');evaluation=api.get('/api/v1/dashboard/incidents/'+key+'/evaluation')
    metrics([('Livraison',state.get('dispatch_status','Inconnu')),('Workflow',state.get('workflow_status','Inconnu')),('Décision',(state.get('decision') or {}).get('decision','Non enregistrée'))])
    section('CHAÎNE DE PREUVES','Parcours observé','Les étapes non attestées restent explicitement non établies.')
    timeline([('Détection','Non établie par ce dossier'),('Qualification SOC','Alerte référencée'),('GRC / BIA','Snapshot disponible' if evaluation.get('context') else 'Non observé'),('OPA','Décision persistée' if evaluation.get('opa_decision') else 'Non observée'),('SOAR',state.get('dispatch_status','Inconnu')),('Revue humaine',(state.get('decision') or {}).get('decision','Non enregistrée')),('Continuité','Non exécutée')])
    with st.expander('Identifiants, dates et provenance',expanded=True):st.json(incident);st.json(state)

def policies(api):
    rows=api.get('/api/v1/dashboard/incidents',limit=100)
    section('POLICY INTELLIGENCE','Décisions OPA persistées','Consultation des snapshots existants. Aucun recalcul ni nouvelle décision déclenchée.')
    if not rows:st.info('Aucun snapshot d’incident à consulter. Les évaluations de session sont disponibles dans GRC & Business Impact.');return
    selected=st.selectbox('Incident à examiner',[r['incident_id'] for r in rows])
    evaluation=api.get('/api/v1/dashboard/incidents/'+quote(selected,safe='')+'/evaluation');decision=evaluation['opa_decision']
    metrics([('Classification',decision.get('classification','Inconnue')),('Escalade requise','Oui' if decision.get('escalation_required') is True else 'Non' if decision.get('escalation_required') is False else 'Inconnue'),('Exécution autorisée','Non' if decision.get('execution_allowed') is False else 'État inattendu')])
    st.subheader('Justification');st.write(decision.get('reason','Non disponible'))
    data_table([{'Champ':k,'Valeur':str(v)} for k,v in decision.items()],key='policy')

def lab():
    section('RESILIX BANK','Le contexte bancaire de votre démonstration.','Un serveur distinct. Des fonctionnalités réelles de laboratoire. Une intégration à qualifier.')
    timeline([('Banque','Portail de démonstration'),('Observations','Journaux locaux'),('SOC / IA','Flux séparé'),('Intégration','Non attestée dans cette branche')])
    st.info('État du serveur : non vérifié. Aucune connexion automatique entre les journaux bancaires et les détecteurs IA n’est revendiquée.')
    value=os.getenv('RESILIX_BANK_URL','http://127.0.0.1:8080');p=urlsplit(value)
    if p.scheme in ('http','https') and p.hostname in ('localhost','127.0.0.1','::1') and not p.username and not p.password and not p.query and not p.fragment:st.link_button('Ouvrir RESILIX BANK',value,icon=':material/open_in_new:')
    else:st.error('RESILIX_BANK_URL doit désigner un serveur local sans identifiants ni paramètres privés.')
    source=ROOT/'demo_lab/README.md'
    if source.exists():
        with st.expander('Fonctionnalités et architecture du laboratoire — documentation versionnée'):st.markdown(source.read_text(encoding='utf-8-sig'),unsafe_allow_html=False)
