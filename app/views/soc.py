"""SOC console over persisted RF and V8.1 observations."""
import pandas as pd
import streamlit as st
from jsonschema import ValidationError as SchemaValidationError
from app.integration import APIError, qualify
from app.components.charts import scores as score_chart
from app.views.context import Context

def render(api, alerts):
    context=Context(api,alerts)
    record,table,refresh=context.record,context.table,context.refresh
    selected_alert,selected_incident=context.selected_alert,context.selected_incident
    try:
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
                score_chart(group,key='scores_'+str(scenario))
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
    except (APIError,ValueError,KeyError,OSError,SchemaValidationError) as exc:
        st.error('Opération non confirmée : données, service ou configuration indisponibles. Vérifiez localement avant toute répétition.')
