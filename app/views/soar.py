"""SOAR status and existing individual human-review flow."""
from urllib.parse import quote
import streamlit as st
from jsonschema import ValidationError as SchemaValidationError
from app.integration import APIError, now
from app.components.identity import timeline
from app.views.context import Context

def render(api, alerts):
    context=Context(api,alerts)
    record,table,refresh=context.record,context.table,context.refresh
    selected_alert,selected_incident=context.selected_alert,context.selected_incident
    try:
        incident=selected_incident(); iid=incident['incident_id']
        state=api.get(f'/api/v1/incidents/{iid}/status')
        snapshot=api.get(f'/api/v1/dashboard/incidents/{iid}/evaluation')
        c=st.columns(2); c[0].metric('Livraison n8n',state['dispatch_status']); c[1].metric('Workflow',state['workflow_status'])
        timeline([('Livraison',state['dispatch_status']),('Workflow',state['workflow_status']),('Revue humaine',(state.get('decision') or {}).get('decision','Non enregistrée'))])
        if state.get('approval_expires_at'):st.caption('Échéance backend : '+state['approval_expires_at'])
        with st.expander('Dossier source et horodatages'):st.json(incident);st.json(state)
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
    except (APIError,ValueError,KeyError,OSError,SchemaValidationError) as exc:
        st.error('Opération non confirmée : données, service ou configuration indisponibles. Vérifiez localement avant toute répétition.')
