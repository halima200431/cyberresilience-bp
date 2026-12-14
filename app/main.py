"""Studio V6 shell: native Streamlit controls over the preserved collective views."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import json
import os
from html import escape
import streamlit as st
from dotenv import load_dotenv
from app.integration import ROOT, Client, APIError, now
from app.config import PAGES
from app.components.presentation import palette_css, SUBVIEWS
from app.components.identity import brand, hero, section, architecture
from app.views import workspaces, operations, reports

load_dotenv(ROOT/'.env',override=False)
st.set_page_config(page_title='RESILIX AI | Studio',page_icon=str(ROOT/'app/assets/logo.svg'),layout='wide',initial_sidebar_state='collapsed')
st.session_state['_table_sequence']=0
st.session_state.setdefault('receipts',[])
st.session_state.setdefault('evaluations',{})
labels=[p.label for p in PAGES]
if st.session_state.get('studio_nav') not in labels: st.session_state['studio_nav']='Accueil'
if st.session_state.get('studio_theme') not in ('light','dark'): st.session_state['studio_theme']='light'
with st.container(key='studio_header'):
    a,b,c=st.columns([1.35,6.0,1.5],gap='small',vertical_alignment='center')
    with a: brand()
    with b: label=st.radio('Navigation principale',labels,horizontal=True,label_visibility='collapsed',key='studio_nav')
    with c: theme=st.radio('Thème',['light','dark'],format_func=lambda x:'Light' if x=='light' else 'Dark',horizontal=True,label_visibility='collapsed',key='studio_theme')
st.markdown('<style>'+palette_css(theme)+(ROOT/'app/styles/theme.css').read_text(encoding='utf-8')+'</style>',unsafe_allow_html=True)
page=next(p for p in PAGES if p.label==label)
with st.sidebar:
    brand()
    st.caption('ENVIRONNEMENT DE DÉMONSTRATION')
    st.badge('Simulation',icon=':material/science:')
    st.caption('PCA/PRA : aucune exécution réelle')
    service_status=st.empty()
    with st.expander('Connexions et session',icon=':material/settings:'):
        st.caption('Les paramètres proviennent de la configuration locale. Les secrets ne sont jamais affichés.')
        st.write('Revue humaine : compte individuel requis.')
        st.write('Réponses observées :',len(st.session_state.receipts))
    if st.session_state.receipts:
        st.download_button('Exporter les preuves',json.dumps({'scope':'local_simulation','receipts':st.session_state.receipts},ensure_ascii=False,indent=2),file_name='resilix_session.json',mime='application/json',icon=':material/download:')
    st.caption('Journal temporaire de session. Les identifiants individuels de simulation peuvent figurer dans l’export.')
if page.key=='home':
    hero(theme)
else:
    st.markdown(f'<div class="studio-pagehead"><span class="studio-kicker">RESILIX AI / {escape(page.label)}</span><h1>{escape(page.label)}</h1><p>{escape(page.subtitle)}</p></div>',unsafe_allow_html=True)
    with st.container(key='studio_subnav'):
        if page.label in SUBVIEWS:
            options=SUBVIEWS[page.label]; durable='studio_sub_'+page.label; widget='studio_sub_widget_'+page.key
            # Retain subview choices across navigation without retaining hidden input widgets.
            requested=st.session_state.get(durable,options[0])
            if requested not in options:requested=options[0]
            if st.session_state.get(widget)!=requested:st.session_state[widget]=requested
            def remember():st.session_state[durable]=st.session_state[widget]
            sub=st.radio('Espace détaillé',options,horizontal=True,key=widget,label_visibility='collapsed',on_change=remember)
        else: sub=None
# Reads only at navigation/theme changes. Mutations remain in the explicit original forms.
api=None; alerts=[]; available=False
try:
    api=Client(os.getenv('RESILIX_API_URL','http://127.0.0.1:8010'),os.getenv('API_TOKEN',''))
    with st.spinner('Lecture des observations backend…'):
        api.get('/health'); alerts=api.get('/api/v1/alerts')
        if not isinstance(alerts,list):raise ValueError('format')
    available=True
    service_status.success('FastAPI · lecture confirmée')
except (APIError,ValueError):
    api=None;alerts=[]
    service_status.warning('FastAPI · non confirmé')
status,refresh=st.columns([5,1])
with status:
    if available:st.caption('● FastAPI · lecture authentifiée confirmée · '+now()+' · autres services non vérifiés')
    else:st.caption('○ Backend non confirmé · les résultats historiques restent distincts des observations opérationnelles.')
with refresh:
    if st.button('Actualiser',icon=':material/refresh:',use_container_width=True):st.rerun()
if not available and page.key!='home':
    st.warning('Observations indisponibles. Vérifiez le service et sa configuration locale, puis actualisez. Aucune opération ne sera répétée automatiquement.')
try:
    if page.key=='home':
        operations.home_metrics(available)
        architecture('home')
    elif page.key=='overview':
        architecture('overview')
        operations.overview(api,alerts,available=available)
        with st.expander('Contexte du laboratoire bancaire'):
            operations.lab()
    elif page.key=='reports':reports.render(api,alerts,available)
    elif page.key=='continuity':workspaces.render('Comparaison et RTO',api,alerts)
    elif available:
        if page.key=='incidents':
            if sub=='SOAR & revue humaine':workspaces.render('SOAR et revue humaine',api,alerts)
            else:operations.incidents(api)
        elif page.key=='grc':
            if sub=='Décisions OPA':operations.policies(api)
            else:workspaces.render('GRC / BIA / OPA',api,alerts)
        elif page.key=='soc':
            workspaces.render('Scénarios de recette' if sub=='Simulation RF / V8.1' else 'SOC et IA',api,alerts)
    else:
        section('CONNEXION REQUISE','Les données restent à la source.','Cette vue sera disponible dès qu’une lecture authentifiée aura réussi. Les résultats historiques restent consultables dans Continuité.')
except (APIError,ValueError,KeyError,OSError,TypeError):
    st.error('Les données demandées ne sont pas disponibles ou ne respectent pas le format attendu. Vérifiez le service local ; aucun résultat n’a été inventé.')
# Keep receipts export visible even when the sidebar is collapsed.
if st.session_state.receipts:
    st.download_button('Exporter les preuves de session',json.dumps({'scope':'local_simulation','receipts':st.session_state.receipts},ensure_ascii=False,indent=2),file_name='resilix_session.json',mime='application/json',key='studio_export_footer')
st.markdown('<div class="studio-footer">RESILIX AI · Intelligence & résilience bancaire &nbsp;·&nbsp; Studio V6 &nbsp;·&nbsp; Simulation et données observées distinguées</div>',unsafe_allow_html=True)
