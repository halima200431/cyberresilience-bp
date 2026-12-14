"""Preserved collective simulation inputs and explicit submissions."""
import json
import uuid
import streamlit as st
from jsonschema import ValidationError as SchemaValidationError
from app.integration import APIError, now, read_rf_csv, rf_request, historical_records, normalize_scores, digest, publish_demo_hec
from app.views.context import Context

def render(api, alerts):
    context=Context(api,alerts)
    record,table,refresh=context.record,context.table,context.refresh
    selected_alert,selected_incident=context.selected_alert,context.selected_incident
    try:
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
                progress=st.progress(0,text='Transmission des fenêtres validées')
                for index,score in enumerate(scores):
                    result=api.post('/api/v1/surveillance',score); record('surveillance_V81',result)
                    progress.progress((index+1)/len(scores),text=f'{index+1} / {len(scores)} fenêtres confirmées')
                st.success('Fenêtres acceptées par FastAPI. Examiner les priorités dans SOC et IA.')
            fresh=st.checkbox('Je confirme que ce run est nouveau et non indexé dans Splunk')
            if st.button('Publier le même run dans Splunk HEC',disabled=not fresh):
                result=publish_demo_hec(records,run,fresh); record('HEC_V81',result); st.success(f"HEC a accepté {result['hec_accepted']} fenêtres ; vérifier leur indexation dans Splunk.")
        st.caption('HEC et API partagent le même run et les mêmes score_id. Ne jamais renvoyer automatiquement une livraison HEC incertaine. L’indexation doit être vérifiée dans Splunk.')
    except (APIError,ValueError,KeyError,OSError,SchemaValidationError) as exc:
        st.error('Opération non confirmée : données, service ou configuration indisponibles. Vérifiez localement avant toute répétition.')
