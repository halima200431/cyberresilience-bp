"""Versioned results and an interactive, explicitly hypothetical RTO exercise."""
import json
import pandas as pd
import streamlit as st
from jsonschema import ValidationError as SchemaValidationError
from app.integration import ROOT, REPORT, APIError, continuity
from app.components.charts import bars, show, COLORS
from app.components.ui import data_table, metrics
from app.views.context import Context
import plotly.express as px


def render_exercise(api,timing,scope):
    try:
        ctx=api.get('/api/v1/grc/risks/RISK-011/context')
        st.write(f"Service : {ctx['service_id']} — RTO BIA : {ctx['rto_minutes']} min")
        saved=st.session_state.setdefault('studio_rto_inputs',{'down':600,'phase':1200,'recovery':14000})
        inputs=[('down','Qualification + GRC + SOAR + préparation (s)',3600),('phase','Instant fictif de l’interruption (s)',7200),('recovery','Durée de rétablissement (s)',86400)]
        mode=st.radio('Réglage des hypothèses',['Curseurs','Valeurs numériques'],horizontal=True,key='rto_mode_'+scope)
        def remember(name,widget):
            st.session_state['studio_rto_inputs'][name]=st.session_state[widget]
        left,right=st.columns([1,1.35],gap='large')
        with left:
            for name,label,limit in inputs:
                widget=f'rto_{scope}_{mode}_{name}'
                if st.session_state.get(widget)!=saved[name]:st.session_state[widget]=saved[name]
                if mode=='Curseurs':
                    st.slider(label,min_value=0,max_value=max(limit,int(saved[name])),step=1,key=widget,on_change=remember,args=(name,widget))
                else:
                    st.number_input(label,min_value=0,step=1,key=widget,on_change=remember,args=(name,widget))
            st.caption('Hypothèses de simulation, jamais des mesures bancaires. Les valeurs sont partagées entre Overview et Continuité pendant cette session.')
        result=continuity(ctx['rto_minutes'],timing['paired_ai_mttd'],timing['paired_rule_mttd'],saved['phase'],saved['down'],saved['recovery'])
        with right:
            metrics([('IA · indisponibilité simulée',f"{result['IA']['indisponibilite_simulee_s']:.0f} s"),('Objectif RTO',f"{ctx['rto_minutes']*60} s")])
            frame=pd.DataFrame({'Approche':['Règles','V8.1','Objectif RTO'],'Durée (s)':[result['Règles']['indisponibilite_simulee_s'],result['IA']['indisponibilite_simulee_s'],ctx['rto_minutes']*60]})
            fig=px.bar(frame,y='Approche',x='Durée (s)',orientation='h',color='Approche',color_discrete_sequence=COLORS,text_auto=True)
            fig.update_layout(showlegend=False);show(fig,'rto_chart_'+scope)
            st.write('Objectif RTO simulé :', 'respecté' if result['IA']['rto_respecte_simulation'] else 'non respecté')
        with st.expander('Détails du calcul et provenance'):
            data_table([dict(approche=k,**v) for k,v in result.items()],key='rto_details_'+scope)
            st.caption('Interruption et reprise hypothétiques identiques ; aucun service réel interrompu. Si les deux préparations précèdent l’interruption, la durée simulée est identique.')
        st.download_button('Exporter le calcul hypothétique',json.dumps({'scope':'hypothetical_only','inputs':{'rto_minutes':ctx['rto_minutes'],'phase_s':saved['phase'],'downstream_s':saved['down'],'recovery_s':saved['recovery']},'results':result},ensure_ascii=False,indent=2),file_name='rto_simulation.json',mime='application/json',key='rto_download_'+scope)
    except (APIError,ValueError,KeyError,OSError,TypeError,SchemaValidationError):
        st.warning('Contexte BIA ou calcul non disponible. Aucun RTO de substitution utilisé.')


def render(api, alerts):
    context=Context(api,alerts)
    try:
        report=json.loads(REPORT.read_text(encoding='utf-8-sig')); ai=report['methods']['ai']; timing=ai['timing']; m=ai['metrics']
        st.subheader('Comparaison historique V8.1 / règles hors ligne')
        st.warning('Wheeler et Wilson réutilisés ; pas de test indépendant, ni benchmark Splunk en production.')
        metrics([('Précision',f"{m['precision']:.2%}"),('Rappel',f"{m['recall']:.2%}"),('F1',f"{m['f1']:.2%}"),('Réduction MTTD',f"{timing['reduction']:.2%}")])
        comparison=pd.DataFrame({'Approche':['V8.1','Règles'],'MTTD (s)':[timing['paired_ai_mttd'],timing['paired_rule_mttd']]})
        bars(comparison,'Approche','MTTD (s)','historical_mttd')
        with st.expander('Paires expérimentales et provenance'):context.table(timing['pairs'])
        context.table(m['opportunities'])
        st.caption('Lead Time = marge avant webshell annoté, pas avant une interruption bancaire mesurée.')
        with st.expander('Rapport scientifique versionné'):st.markdown((ROOT/'docs/evidence/sprint3/RESILIXAI_Comparaison_Scientifique.md').read_text(encoding='utf-8-sig'))
        if api is None:
            st.info('Le calcul RTO requiert le contexte BIA authentifié. Les résultats historiques restent consultables hors connexion.');return
        st.subheader('Exercice métier RTO — hypothèses, non mesures')
        render_exercise(api,timing,'continuity')
    except (APIError,ValueError,KeyError,OSError,SchemaValidationError,TypeError):
        st.error('Opération non confirmée : données, service ou configuration indisponibles. Vérifiez localement avant toute répétition.')
