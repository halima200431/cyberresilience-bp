"""Studio V6 visual identity with escaped text and native navigation controls."""
from html import escape
import streamlit as st
from app.components.presentation import diagram_uri, STAGES


def navigate(page, subview=None):
    st.session_state['studio_nav'] = page
    if subview is not None:
        # Widget is initialized from this durable selection when the target page opens.
        st.session_state['studio_sub_'+page] = subview


def brand():
    st.markdown('<div class="studio-brand"><span class="studio-mark">r<i>.</i></span><b>RESILIX <em>AI</em></b></div>',unsafe_allow_html=True)


def hero(theme='light'):
    left,right = st.columns([1.08,1],gap='large',vertical_alignment='center')
    with left:
        st.markdown('''<div class="studio-hero-copy"><span class="studio-kicker">Intelligence au service de la résilience</span><h1>Voir plus tôt.<br>Décider <em>mieux.</em></h1><p>De la détection intelligente à la continuité bancaire, explorez une chaîne de décision qui relie les signaux cyber à leurs impacts métiers.</p></div>''',unsafe_allow_html=True)
        a,b=st.columns(2)
        a.button('Explorer la détection →',type='primary',use_container_width=True,on_click=navigate,args=('IA & SOC','Surveillance SOC'),key='hero_soc')
        b.button('Suivre un incident',use_container_width=True,on_click=navigate,args=('Incidents','Dossiers & corrélation'),key='hero_incident')
        st.caption('Plateforme académique · environnement de simulation · aucune exécution de reprise réelle.')
    with right:
        # A single SVG coordinate system from the approved V6: halo and center coincide.
        st.markdown('<div class="studio-orbit"><img alt="Architecture conceptuelle : IA, SOC, GRC, SOAR et continuité" src="'+diagram_uri(theme)+'"><div class="studio-orbit-caption"><span>↗</span><div><b>Une chaîne de décision</b><small>Architecture conceptuelle · aucun statut réel</small></div></div></div>',unsafe_allow_html=True)


def section(kicker,title,description=''):
    st.markdown('<div class="section-heading"><span>'+escape(kicker)+'</span><h3>'+escape(title)+'</h3><p>'+escape(description)+'</p></div>',unsafe_allow_html=True)


def architecture(scope):
    section('01 / ARCHITECTURE','La résilience, étape par étape.','Sélectionnez un maillon pour découvrir son rôle, ses données et ses limites.')
    # No fake workflow progress: this is conceptual navigation, not incident state.
    def select(idx):
        st.session_state['studio_stage'] = idx
    idx=st.session_state.setdefault('studio_stage',1)
    with st.container(key='studio_arch_'+scope):
        cols=st.columns(7,gap='small')
        for i,(name,sub,*_) in enumerate(STAGES):
            with cols[i]:
                st.button(f'{i+1:02d} · {name}',type='primary' if idx==i else 'secondary',key=f'{scope}_stage_{i}',on_click=select,args=(i,),use_container_width=True)
                st.caption(sub)
        name,sub,description,page,view=STAGES[idx]
        st.markdown(f'<div class="studio-stage-detail"><b>{escape(name)} · {escape(sub)}</b><p>{escape(description)}</p></div>',unsafe_allow_html=True)
        if scope!='overview' or page!='Overview':
            st.button('Explorer cet espace →',key=scope+'_stage_link',on_click=navigate,args=(page,view))


def timeline(steps):
    cards=''.join('<div class="timeline-step"><span>'+str(i+1).zfill(2)+'</span><b>'+escape(name)+'</b><small>'+escape(str(status))+'</small></div>' for i,(name,status) in enumerate(steps))
    st.markdown('<div class="timeline">'+cards+'</div>',unsafe_allow_html=True)
