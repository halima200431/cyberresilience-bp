"""Shared workflow selectors and receipts; no parallel storage or credentials."""
from urllib.parse import quote
import streamlit as st
from app.integration import now
from app.components.ui import data_table
class Context:
    def __init__(self,api,alerts):self.api,self.alerts=api,alerts
    def record(self,kind,data):st.session_state.receipts.append({'step':kind,'observed_at':now(),'result':data})
    def table(self,rows):
        index=st.session_state.setdefault('_table_sequence',0)
        data_table(rows,key='workflow_'+str(index),details=any('alert_id' in r or 'score_id' in r for r in rows))
        st.session_state['_table_sequence']=index+1
    def refresh(self):st.rerun()
    def selected_alert(self):
        if not self.alerts:st.info('Aucune alerte qualifiée disponible.');st.stop()
        choices={a['alert_id']:a for a in self.alerts}
        key=st.selectbox('Alerte SOC',list(choices),format_func=lambda k:f"{k} | {choices[k]['attack_type']} | {choices[k]['severity']}")
        return choices[key]
    def selected_incident(self):
        offset=st.number_input('Offset des incidents',min_value=0,step=100,value=0)
        rows=self.api.get('/api/v1/dashboard/incidents',limit=100,offset=int(offset))
        if not rows:st.info('Aucun incident dans cette page.');st.stop()
        choices={r['incident_id']:r for r in rows}
        return choices[st.selectbox('Incident de la page chargée',list(choices))]
