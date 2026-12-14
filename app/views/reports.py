"""Rapports: separate read-only workspace. Existing auth/client retained."""
import re
import json
import streamlit as st
from app.integration import APIError
from app.reporting import collect, label, display
from app.report_pdf import pdf_bytes
from app.components.identity import section
from app.components.ui import metrics


def render(api,alerts,available):
    section('EVIDENCE CENTER','Du signal au dossier de preuve.','Sélectionnez une alerte ou un incident, consultez les éléments corrélés et exportez le rapport PDF.')
    if not available or api is None:
        st.info('Connectez FastAPI pour consulter les dossiers. Aucun rapport fictif ni rapport obsolète ne sera généré.');return
    kind=st.radio('Type de rapport',['alert','incident'],format_func=lambda v:'Par alerte SOC' if v=='alert' else 'Par incident',horizontal=True,key='report_kind')
    offset=int(st.number_input('Offset des incidents (périmètre de recherche)',min_value=0,step=1000,value=0,key='report_offset'))
    try:
        incidents=api.get('/api/v1/dashboard/incidents',limit=1000,offset=offset)
        if not isinstance(incidents,list):raise ValueError('format')
    except (APIError,ValueError):
        incidents=None;st.warning('Lecture des incidents non confirmée. Les alertes disponibles restent consultables.')
    base=alerts if kind=='alert' else incidents or []
    base=[x for x in base if isinstance(x,dict) and isinstance(x.get('alert_id'),str) and x.get('alert_id') and isinstance(x.get('event_id'),str) and x.get('event_id') and (kind=='alert' or isinstance(x.get('incident_id'),str) and x.get('incident_id'))]
    a,b=st.columns([2,1]);query=a.text_input('Rechercher ID, service ou menace',key='report_query').strip().casefold();severities=sorted({str(r.get('severity')) for r in base if r.get('severity') is not None});severity=b.selectbox('Gravité',['Toutes',*severities],key='report_severity')
    keys=('alert_id','incident_id','event_id','service_id','attack_type')
    rows=[r for r in base if (severity=='Toutes' or str(r.get('severity'))==severity) and (not query or any(query in str(r.get(k,'')).casefold() for k in keys))]
    st.caption(f'{len(rows)} dossier(s) correspondant aux filtres, sur {len(base)} dans le périmètre chargé. Aucun total global estimé.')
    if not rows:st.info('Aucun dossier disponible dans ce périmètre.');return
    field='alert_id' if kind=='alert' else 'incident_id';choices={r[field]:r for r in rows}
    selected=st.selectbox('Dossier à examiner',list(choices),format_func=lambda k:f"{k} | {choices[k].get('severity','—')} | {choices[k].get('attack_type','—')}",key='report_selected_'+kind)
    # On-demand GETs only; no new evaluation / action on download or rerun.
    signature=(kind,selected,offset)
    if st.button('Charger / actualiser le rapport',type='primary',key='report_load'):
        with st.spinner('Lecture et corrélation des preuves…'):
            report=collect(api,kind=kind,selected=choices[selected],alerts=alerts,incident_page=incidents,evaluations=st.session_state.get('evaluations',{}),error_types=(APIError,ValueError),offset=offset)
            st.session_state['report_document']=(signature,report)
    saved=st.session_state.get('report_document')
    if not saved or saved[0]!=signature:st.caption('Chargez le dossier pour obtenir les preuves et activer le téléchargement.');return
    report=saved[1]
    st.caption('Instantané de lecture : '+report['generated_at']+' UTC. Actualisez pour obtenir les changements ultérieurs.')
    metrics([('Alerte',report['alert_id']),('Gravité',display(report['severity'])),('Incidents corrélés',len(report['incident_ids'])),('Éléments de preuve',len(report['sections']))])
    st.warning('Usage interne : les identifiants et justifications peuvent être sensibles. Vérifiez le rapport avant de le partager.')
    name='RESILIX_Rapport_'+re.sub(r'[^A-Za-z0-9_-]','_',report['id'])[:100]
    left,right=st.columns(2)
    try:
        left.download_button('Télécharger le rapport PDF',pdf_bytes(report),file_name=name+'.pdf',mime='application/pdf',type='primary',icon=':material/picture_as_pdf:',key='report_pdf',use_container_width=True)
    except ImportError:left.info('Pour activer le PDF : installer reportlab dans le venv (voir guide).')
    right.download_button('Exporter les preuves JSON',json.dumps(report,ensure_ascii=False,indent=2),file_name=name+'.json',mime='application/json',key='report_json',use_container_width=True)
    tab1,tab2,tab3,tab4=st.tabs(['Parcours','Chronologie','Détails et décisions','Sources et limites'])
    with tab1:
        section('TRAÇABILITÉ','Le parcours documenté','Les étapes non confirmées restent visibles.')
        for i,row in enumerate(report['steps'],1):
            with st.container(border=True):
                a,b=st.columns([3,2]);a.text(f'{i:02d} · {row["étape"]}');b.text(row['état']);st.caption(row['preuve'])
    with tab2:
        if report['dates']:st.dataframe(report['dates'],hide_index=True,use_container_width=True)
        else:st.info('Aucun horodatage source disponible.')
    with tab3:
        for s in report['sections']:
            with st.expander(s['title'],expanded=True):
                st.caption(s['source']);st.dataframe([{'Champ':label(k),'Valeur':display(v)} for k,v in s['data'].items()],hide_index=True,use_container_width=True)
    with tab4:
        st.dataframe(report['sources'],hide_index=True,use_container_width=True)
        for note in report['notes']:st.text('• '+note)
