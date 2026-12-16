"""GRC and BIA context; explicit policy evaluation and incident creation."""
from urllib.parse import quote
import pandas as pd
import plotly.express as px
import streamlit as st
from jsonschema import ValidationError as SchemaValidationError
from app.integration import APIError, incident_id
from app.components.identity import section
from app.components.charts import risk_position
from app.views.context import Context

def render(api, alerts):
    context=Context(api,alerts)
    record,table,refresh=context.record,context.table,context.refresh
    selected_alert,selected_incident=context.selected_alert,context.selected_incident
    try:
        alert=selected_alert()
        with st.expander('Preuve de l’alerte'):
            st.json(alert)
        existing=next((i for i in api.get('/api/v1/dashboard/incidents',limit=1000) if i['alert_id']==alert['alert_id']),None)
        iid=existing['incident_id'] if existing else incident_id(alert)
        if existing:
            st.caption('Évaluation persistée à la création de l’incident')
            evaluation=api.get(f"/api/v1/dashboard/incidents/{quote(iid,safe='')}/evaluation")
        else:
            if st.button('Évaluer via le moteur GRC et OPA'):
                evaluation=api.post('/api/v1/grc/incidents/evaluate',{'alert_id':alert['alert_id'],'incident_id':iid}); st.session_state.evaluations[iid]=evaluation; record('evaluation_GRC_OPA',evaluation)
            evaluation=st.session_state.evaluations.get(iid)
        if evaluation:
            ctx=evaluation['context']; dec=evaluation['opa_decision']; cols=st.columns(4)
            for col,title,val in zip(cols,['Risque','Score inhérent','RTO (min)','RPO (min)'],[ctx['risk_id'],ctx['risk_score'],ctx['rto_minutes'],ctx['rpo_minutes']]): col.metric(title,val)
            assessment=evaluation['assessment']
            if 'impact' in assessment and 'probability' in assessment:
                section('RISK POSITION','Position du risque inhérent','Impact et probabilité retournés par le moteur GRC. Aucun score graphique recalculé.')
                risk_position(assessment,'risk_position')
            st.caption('Score résiduel : non fourni par ce contrat. Criticité métier : '+str(ctx.get('business_criticality','Non disponible')))
            with st.expander('Impact métier et évaluation GRC'):
                table([{'Indicateur':k,'Valeur':str(v)} for k,v in ctx.items()]); table([evaluation['assessment']])
            st.subheader('Décision OPA')
            table([dec])
            st.caption('Provenance : snapshot persisté' if existing else 'Provenance : réponse GRC / OPA observée pendant cette session')
            if existing: st.info(f'Incident déjà persisté : {iid}. Consulter SOAR.')
            elif evaluation.get('soar_payload'):
                st.warning('Revue de crise recommandée ; création explicite nécessaire. Aucun PCA/PRA réel.')
                if st.button('Créer l’incident de revue de crise simulée'):
                    result=api.post('/api/v1/incidents',evaluation['soar_payload']); record('incident',result); refresh()
            else: st.info('Pas d’escalade de crise recommandée. Aucun incident SOAR créé.')
    except (APIError,ValueError,KeyError,OSError,SchemaValidationError) as exc:
        st.error('Opération non confirmée : données, service ou configuration indisponibles. Vérifiez localement avant toute répétition.')
