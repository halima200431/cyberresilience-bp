"""RESILIX AI — local academic integration dashboard."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import json
import os
import uuid
import streamlit as st
import pandas as pd
from dotenv import load_dotenv
from jsonschema import ValidationError as SchemaValidationError
from app.integration import (ROOT, REPORT, Client, APIError, now, incident_id, read_rf_csv,
    rf_request, historical_records, normalize_scores, qualify, continuity, digest, publish_demo_hec)

load_dotenv(ROOT/'.env', override=False)
st.set_page_config(page_title='RESILIX AI', page_icon='🛡️', layout='wide')
st.title('RESILIX AI | Cyber-résilience bancaire')
st.caption('Prototype académique local — décisions et PCA/PRA exclusivement simulés. Aucune action réelle.')
page=st.sidebar.radio('Navigation', ['Vue générale','SOC et IA','Scénarios de recette','GRC / BIA / OPA','SOAR et revue humaine','Comparaison et RTO'])
try:
    api=Client(os.getenv('RESILIX_API_URL','http://127.0.0.1:8010'),os.getenv('API_TOKEN',''))
    api.get('/health')
    alerts=api.get('/api/v1/alerts')
except (APIError,ValueError) as exc:
    st.error(str(exc)); st.stop()
st.sidebar.success('FastAPI accessible et jeton accepté')
st.sidebar.markdown('[Splunk local](http://127.0.0.1:8000) · [Documentation API](http://127.0.0.1:8010/docs)')
if 'receipts' not in st.session_state: st.session_state.receipts=[]
if 'evaluations' not in st.session_state: st.session_state.evaluations={}


def record(kind, data):
    st.session_state.receipts.append({'step':kind,'observed_at':now(),'result':data})


def table(rows):
    if rows: st.dataframe(pd.DataFrame(rows),use_container_width=True,hide_index=True)
    else: st.info('Aucun résultat disponible pour cette sélection.')


def refresh():
    st.rerun()


def selected_alert():
    if not alerts:
        st.info('Aucune alerte qualifiée disponible.'); st.stop()
    choices={a['alert_id']:a for a in alerts}
    choice=st.selectbox('Alerte SOC',list(choices),format_func=lambda k:f"{k} | {choices[k]['attack_type']} | {choices[k]['severity']}")
    return choices[choice]


def selected_incident():
    incs=api.get('/api/v1/dashboard/incidents',limit=100)
    if not incs:
        st.info('Aucun incident de revue de crise persisté.'); st.stop()
    options={i['incident_id']:i for i in incs}
    choice=st.selectbox('Incident (100 derniers)',list(options))
    return options[choice]

try:
    if page=='Vue générale':
        detections=api.get('/api/v1/dashboard/detections',limit=100)
        incidents=api.get('/api/v1/dashboard/incidents',limit=100)
        c=st.columns(3)
        c[0].metric('Alertes qualifiées',len(alerts))
        c[1].metric('Détections RF chargées (max 100)',len(detections))
        c[2].metric('Incidents chargés (max 100)',len(incidents))
        st.subheader('Alertes SOC persistées'); table(alerts[-100:])
        st.subheader('Incidents de revue de crise'); table(incidents)
        st.info('Les statuts SOAR sont lus dans FastAPI, pas déduits du score IA. Les données de Splunk restent consultables dans son dashboard.')
    elif page=='SOC et IA':
        st.subheader('Random Forest E0 — résultats réellement persistés')
        offset=st.number_input('Offset RF',min_value=0,step=100,value=0)
        rf=api.get('/api/v1/dashboard/detections',limit=100,offset=int(offset))
        table([{k:v for k,v in r.items() if k!='alert'} for r in rf])
        st.subheader('V8.1 — surveillance, pas une attaque confirmée')
        run=st.text_input('Filtre run_id (vide = tous)')
        filt=st.selectbox('Priorités',['Toutes','Prioritaires','Non prioritaires'])
        off=st.number_input('Offset V8.1',min_value=0,step=100,value=0)
        params={'limit':100,'offset':int(off)}
        if run: params['run_id']=run
        if filt!='Toutes': params['priority']=filt=='Prioritaires'
        stored=api.get('/api/v1/surveillance',**params)
        scores=[dict(x['score'],ingested_at=x['ingested_at']) for x in stored]
        table(scores)
        if scores:
            frame=pd.DataFrame(scores); frame['window_end']=pd.to_datetime(frame['window_end'])
            for scenario, group in frame.groupby('scenario'):
                st.caption(f'{scenario} — page chargée uniquement')
                st.line_chart(group.set_index('window_end')[['score','threshold']])
        known={a['event_id'] for a in alerts}
        eligible={x['score']['score_id']:x['score'] for x in stored if x['score']['priority'] and x['score']['event_id'] not in known}
        if eligible:
            st.subheader('Qualification SOC explicite (exercice)')
            with st.form('qualify'):
                key=st.selectbox('Priorité à examiner',list(eligible))
                severity=st.selectbox('Gravité attribuée par le SOC',['low','medium','high','critical'])
                confirm=st.checkbox('Je confirme la qualification WEB dans le cadre de la simulation')
                submitted=st.form_submit_button('Enregistrer l’alerte qualifiée')
            if submitted:
                result=api.post('/api/v1/alerts',qualify(eligible[key],severity,confirm)); record('qualification_SOC',result); refresh()
        st.subheader('Alertes qualifiées'); table(alerts[-100:])
    elif page=='Scénarios de recette':
        st.subheader('DDoS — inférence RF réelle via FastAPI')
        st.caption('Utiliser les 78 colonnes prétraitées E0. Label est ignoré. Les dates de soumission ne sont pas des dates historiques de capture.')
        upload=st.file_uploader('CSV prétraité E0 (par exemple data/processed/test.csv)',type='csv')
        if upload:
            rows=read_rf_csv(upload.getvalue())
            row=st.number_input('Ligne parmi les 50 premières',min_value=1,max_value=len(rows),value=1)
            sev=st.selectbox('Gravité de l’exercice',['low','medium','high','critical'])
            known=st.checkbox('Le contexte DDoS de cette observation est établi indépendamment du score')
            if 'rf_run' not in st.session_state: st.session_state.rf_run='rf128-'+uuid.uuid4().hex[:12]
            rf_run=st.text_input('Identifiant de session RF',key='rf_run')
            if st.button('Exécuter Random Forest'):
                if not rf_run.strip(): raise ValueError('Identifiant de session requis')
                key=digest(rf_run,rows[int(row)-1],int(row),sev,known)
                pending=st.session_state.setdefault('rf_requests',{})
                if key not in pending: pending[key]=rf_request(rows[int(row)-1],key,int(row),now(),sev,known)
                result=api.post('/api/v1/detections',pending[key]); record('inference_RF',result); st.session_state.last_rf=result
        if 'last_rf' in st.session_state: st.json(st.session_state.last_rf)
        st.divider(); st.subheader('WEB — rejeu de scores V8.1')
        source=st.radio('Source',['Extrait historique versionné','Sortie JSONL du service d’inférence V8.1'])
        if source=='Extrait historique versionné':
            scenario=st.selectbox('Scénario',['wheeler','wilson'])
            records=historical_records(scenario)
            st.warning('Extrait ciblé autour de la première priorité historique : démonstration de transport, pas mesure indépendante ni nouvelle inférence.')
        else:
            f=st.file_uploader('JSONL produit par inference_v81.py',type='jsonl')
            records=[json.loads(line) for line in f.getvalue().decode('utf-8-sig').splitlines() if line.strip()] if f else []
        if 'web_run' not in st.session_state: st.session_state.web_run='demo128-'+uuid.uuid4().hex[:12]
        run=st.text_input('Run ID (identique au run Splunk pour corrélation)',key='web_run')
        if records:
            scores=normalize_scores(records,run)
            st.write(f'{len(scores)} fenêtres, {sum(s["priority"] for s in scores)} priorités. Aucun passage automatique en alerte.')
            st.download_button('Exporter le JSONL original pour le publisher Splunk existant', '\n'.join(json.dumps(x) for x in records)+'\n',file_name='scores.jsonl',mime='application/x-ndjson')
            if st.button('Transmettre à FastAPI'):
                for score in scores:
                    result=api.post('/api/v1/surveillance',score); record('surveillance_V81',result)
                st.success('Fenêtres acceptées par FastAPI. Examiner les priorités dans SOC et IA.')
            fresh=st.checkbox('Je confirme que ce run est nouveau et non indexé dans Splunk')
            if st.button('Publier le même run dans Splunk HEC',disabled=not fresh):
                result=publish_demo_hec(records,run,fresh); record('HEC_V81',result); st.success(f"HEC a accepté {result['hec_accepted']} fenêtres ; vérifier leur indexation dans Splunk.")
        st.caption('HEC et API partagent le même run et les mêmes score_id. Ne jamais renvoyer automatiquement une livraison HEC incertaine. L’indexation doit être vérifiée dans Splunk.')
    elif page=='GRC / BIA / OPA':
        alert=selected_alert()
        st.json(alert)
        existing=next((i for i in api.get('/api/v1/dashboard/incidents',limit=1000) if i['alert_id']==alert['alert_id']),None)
        iid=existing['incident_id'] if existing else incident_id(alert)
        if existing:
            st.caption('Évaluation persistée à la création de l’incident')
            evaluation=api.get(f'/api/v1/dashboard/incidents/{iid}/evaluation')
        else:
            if st.button('Évaluer via le moteur GRC et OPA'):
                evaluation=api.post('/api/v1/grc/incidents/evaluate',{'alert_id':alert['alert_id'],'incident_id':iid}); st.session_state.evaluations[iid]=evaluation; record('evaluation_GRC_OPA',evaluation)
            evaluation=st.session_state.evaluations.get(iid)
        if evaluation:
            ctx=evaluation['context']; dec=evaluation['opa_decision']; cols=st.columns(4)
            for col,title,val in zip(cols,['Risque','Score inhérent','RTO (min)','RPO (min)'],[ctx['risk_id'],ctx['risk_score'],ctx['rto_minutes'],ctx['rpo_minutes']]): col.metric(title,val)
            st.subheader('Contexte BIA'); st.json(ctx); st.subheader('Évaluation GRC'); st.json(evaluation['assessment']); st.subheader('Décision OPA'); st.json(dec)
            if existing: st.info(f'Incident déjà persisté : {iid}. Consulter SOAR.')
            elif evaluation.get('soar_payload'):
                st.warning('Revue de crise recommandée ; création explicite nécessaire. Aucun PCA/PRA réel.')
                if st.button('Créer l’incident de revue de crise simulée'):
                    result=api.post('/api/v1/incidents',evaluation['soar_payload']); record('incident',result); refresh()
            else: st.info('Pas d’escalade de crise recommandée. Aucun incident SOAR créé.')
    elif page=='SOAR et revue humaine':
        incident=selected_incident(); iid=incident['incident_id']
        state=api.get(f'/api/v1/incidents/{iid}/status')
        snapshot=api.get(f'/api/v1/dashboard/incidents/{iid}/evaluation')
        c=st.columns(2); c[0].metric('Livraison n8n',state['dispatch_status']); c[1].metric('Workflow',state['workflow_status'])
        st.json(incident); st.json(state)
        st.caption('ACK = prise en charge, pas approbation. Le statut ci-dessus est celui enregistré par le backend.')
        if state['decision'] is None and state['dispatch_status']=='accepted' and state['workflow_status'] in ('acknowledged','awaiting_approval'):
            with st.form('reviewer',clear_on_submit=True):
                user=st.text_input('Compte individuel habilité'); password=st.text_input('Mot de passe',type='password'); decision=st.radio('Décision',['approved','rejected']); reason=st.text_area('Justification'); submitted=st.form_submit_button('Soumettre la décision humaine simulée')
            if submitted:
                if not user or not password or not reason.strip(): st.error('Compte, mot de passe et justification requis.')
                else:
                    result=api.post(f'/api/v1/incidents/{iid}/decision',dict(decision=decision,reason=reason,timestamp=now(),simulation=True),reviewer=(user,password)); record('decision_humaine',result); refresh()
        if state['decision'] and state['decision']['decision']=='approved':
            st.info('Approbation simulée enregistrée. Mesures de continuité à examiner, aucune exécution autorisée.')
            st.write(snapshot['context']['workaround'])
        if st.button('Actualiser le statut'): refresh()
    else:
        report=json.loads(REPORT.read_text(encoding='utf-8')); ai=report['methods']['ai']; timing=ai['timing']; m=ai['metrics']
        st.subheader('Comparaison historique V8.1 / règles hors ligne')
        st.warning('Wheeler et Wilson réutilisés ; pas de test indépendant, ni benchmark Splunk en production.')
        c=st.columns(4); c[0].metric('Précision',f"{m['precision']:.2%}"); c[1].metric('Rappel',f"{m['recall']:.2%}"); c[2].metric('F1',f"{m['f1']:.2%}"); c[3].metric('Réduction MTTD',f"{timing['reduction']:.2%}")
        table(timing['pairs']); st.bar_chart(pd.DataFrame({'MTTD (s)':[timing['paired_ai_mttd'],timing['paired_rule_mttd']]},index=['IA','Règles']))
        table(m['opportunities'])
        st.caption('Lead Time = marge avant webshell annoté, pas avant une interruption bancaire mesurée.')
        st.markdown((ROOT/'docs/evidence/sprint3/RESILIXAI_Comparaison_Scientifique.md').read_text(encoding='utf-8'))
        st.subheader('Exercice métier RTO — hypothèses, non mesures')
        context=api.get('/api/v1/grc/risks/RISK-011/context'); st.write(f"Service : {context['service_id']} — RTO BIA : {context['rto_minutes']} min")
        down=st.number_input('Qualification + GRC + SOAR + préparation (s)',min_value=0,value=600)
        phase=st.number_input('Interruption fictive depuis début du scénario (s)',min_value=0,value=1200)
        recovery=st.number_input('Durée de rétablissement après disponibilité des mesures (s)',min_value=0,value=14000)
        result=continuity(context['rto_minutes'],timing['paired_ai_mttd'],timing['paired_rule_mttd'],phase,down,recovery)
        table([dict(approche=k,**v) for k,v in result.items()])
        st.caption('Interruption et reprise hypothétiques identiques ; aucun service réel n’a été interrompu. Si les deux préparations précèdent l’interruption, le RTO simulé est identique.')
        st.download_button('Exporter le calcul hypothétique',json.dumps({'scope':'hypothetical_only','inputs':{'rto_minutes':context['rto_minutes'],'phase_s':phase,'downstream_s':down,'recovery_s':recovery},'results':result},indent=2),file_name='rto_simulation.json',mime='application/json')
except (APIError,ValueError,KeyError,OSError,SchemaValidationError) as exc:
    st.error(str(exc) if isinstance(exc,(APIError,ValueError)) else 'Données ou configuration indisponibles ; vérifier localement.')

st.sidebar.divider()
st.sidebar.caption('Journal de session : réponses API observées, pas un audit durable complet. Peut contenir des identifiants individuels de simulation.')
if st.session_state.receipts:
    st.sidebar.download_button('Exporter les preuves de session',json.dumps({'scope':'local_simulation','receipts':st.session_state.receipts},ensure_ascii=False,indent=2),file_name='resilix128_session.json',mime='application/json')
