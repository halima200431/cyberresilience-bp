"""Studio V6 landing page. Only read-only health and overview requests."""
import streamlit as st
from app.components.identity import hero, architecture, navigate, brand, section
from app.integration import APIError

PRIMARY = ['Accueil','Overview','IA & SOC','Incidents','GRC & OPA','Continuité']

def navigation(pages):
    with st.container(key='studio_header'):
        a,b,d,c = st.columns(
            [1.15,4.8,0.45,1.2],
            vertical_alignment='center'
        )
        with a:
            brand()
        with b:
            cols = st.columns(len(PRIMARY))
            for col,p in zip(cols,PRIMARY):
                with col:
                    st.button(
                        p,
                        type='primary' if st.session_state['studio_nav']==p else 'secondary',
                        key='v6_nav_'+p,
                        on_click=navigate,
                        args=(p,),
                        use_container_width=True
                    )
        with d:
            with st.popover('⋯', use_container_width=True):
                for p in pages:
                    if p not in PRIMARY:
                        st.button(
                            p,
                            key='v6_extra_'+p,
                            on_click=navigate,
                            args=(p,),
                            use_container_width=True
                        )
        with c:
            theme = st.radio(
                'Thème',
                ['light','dark'],
                format_func=lambda x:'Clair' if x=='light' else 'Sombre',
                horizontal=True,
                key='studio_theme',
                label_visibility='collapsed'
            )
    return st.session_state['studio_nav'],theme

def home(theme, client):
    hero(theme)
    try:
        d=client().get('/api/v1/live/overview')
        if d.get('scope')!='LOCAL_BANK_SOC_READ_ONLY' or d.get('schema_version')!=1: raise ValueError('scope')
        scores=d['v81']['current_scores']
        last=max(scores,key=lambda x:x['window_end_utc']) if scores else {}
        sources=d['pipeline']['sources']
        values=[('Dernier score V8.1',last.get('score')),('Latence de disponibilité (s)',last.get('delay_seconds')),('Sources avec données',sum((x.get('records_in_windows') or 0)>0 for x in sources)),('Préalerte expérimentale','À examiner' if d.get('v81_review',{}).get('status')=='REVIEW_CANDIDATE' else 'Non confirmée')]
        st.caption('Dernière lecture UTC : '+d['generated_utc']+' · couverture partielle')
    except (APIError,ValueError,KeyError,TypeError,AttributeError):
        values=[(x,None) for x in ('Dernier score V8.1','Latence de disponibilité (s)','Sources avec données','Préalerte expérimentale')]
        st.warning('Supervision indisponible. Aucun résultat substitué.')
    with st.container(key='v6_proofstrip'):
        for col,(label,value) in zip(st.columns(4),values):
            with col: st.metric(label,'—' if value is None else value)
    architecture('v6_home')
    section('02 / Espaces','Des décisions mieux éclairées.')
    for col,(title,desc,page) in zip(st.columns(3), [('Comprendre les signaux','Surveillance et qualification des observations.','IA & SOC'),('Mesurer l’impact','Risques, BIA et politiques de décision.','GRC & OPA'),('Préparer la reprise','Objectifs et mesures de continuité.','Continuité')]):
        with col:
            with st.container(border=True):
                st.subheader(title);st.write(desc)
                st.button(page+' →',key='v6_feature_'+page,on_click=navigate,args=(page,))
