"""Local SOC console. Read-only auto-refresh; existing workflows remain explicit."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import json
import os
from urllib.parse import quote
import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv
from app.integration import ROOT, Client, APIError, now, incident_id
from app.components.presentation import palette_css
from app.components.identity import brand
from app.components.studio_v6_home import home, navigation
from app.components.charts import COLORS, show as studio_chart
from app.views import workspaces, operations, reports
from app import science, bank_review
import sqlite3
from api.v81_review_signal import THRESHOLD as V81_THRESHOLD, HOLD as V81_HOLD

load_dotenv(ROOT/'.env',override=False)
st.set_page_config(page_title='RESILIX AI | SOC',page_icon=str(ROOT/'app/assets/logo.svg'),layout='wide',initial_sidebar_state='collapsed')
if st.session_state.get('studio_theme') not in ('light','dark'):st.session_state['studio_theme']='light'
st.session_state['_table_sequence']=0
st.session_state.setdefault('receipts',[])
st.session_state.setdefault('evaluations',{})
PAGES=['Accueil','Overview','IA & SOC','Simulations de sécurité','Réseau & capteurs','Incidents','GRC & OPA','SOAR','Continuité','Performance IA','Rapports','État des services','Archives et validation']
LIVE={'Overview','IA & SOC','Réseau & capteurs','Performance IA','État des services','Incidents','SOAR','Continuité'}
if st.session_state.get('studio_nav') not in PAGES:st.session_state['studio_nav']='Accueil'
page, theme = navigation(PAGES)
auto = True

# The Studio V6 palette remains the single source of theme values.
st.markdown('<style>'+palette_css(theme)+(ROOT/'app/styles/theme.css').read_text(encoding='utf-8')+''' 
[data-testid="stMainBlockContainer"]{max-width:1560px;padding-top:2.6rem}
[data-testid="stAppDeployButton"],.stDeployButton{display:none!important}
[data-testid="stMetricValue"]{font-size:clamp(1.1rem,2.2vw,1.85rem)}
[data-testid="stMetricValue"]>div{white-space:normal;overflow-wrap:anywhere}
.soc-kicker{font-size:.72rem;font-weight:700;letter-spacing:.17em;color:var(--teal);text-transform:uppercase}
.soc-head{border-bottom:1px solid var(--line);padding-bottom:.8rem;margin-bottom:1.15rem}.soc-head h1{font-size:2.45rem;margin:.25rem 0}.soc-head p{margin:0;color:var(--muted)}
.stApp [data-testid="stSidebar"] label[data-baseweb="radio"]{padding:.38rem .55rem;border-radius:10px}.stApp [data-testid="stSidebar"] label[data-baseweb="radio"]:has(input:checked){background:var(--selected)}
.soc-footer{border-top:1px solid var(--line);padding-top:1rem;margin-top:2rem;color:var(--muted);font-size:.75rem}
</style>''',unsafe_allow_html=True)

DESCRIPTIONS={'Simulations de sécurité':'Rejeu historique et préparation de la continuité bancaire.','Overview':'Situation observée, activité et qualité des données.','IA & SOC':'Surveillance des signaux et qualification SOC.','Réseau & capteurs':'Journaux rapprochés, fraîcheur et télémétrie.','Incidents':'Suivi des dossiers, gravité et escalade.','GRC & OPA':'Risques métier, BIA et politiques.','SOAR':'Escalade, orchestration et approbation.','Continuité':'Objectifs BIA et mesures recommandées pour les dossiers.','Performance IA':'Latences mesurées sur les fenêtres disponibles.','Rapports':'Dossiers de preuve et exports.','État des services':'Disponibilité, fraîcheur et qualité des données.','Archives et validation':'Résultats historiques et tests hors ligne.'}
page_title={'Overview':'Tout est lié.','IA & SOC':'Le signal avant l’incident.','Incidents':'Un parcours, des preuves.','GRC & OPA':'Du risque à la décision.','Continuité':'Le temps compte.'}.get(page,page)
if page != 'Accueil':st.markdown(f'<div class="soc-head"><div class="soc-kicker">RESILIX AI / {page}</div><h1>{page_title}</h1><p>{DESCRIPTIONS[page]}</p></div>',unsafe_allow_html=True)

def client():return Client(os.getenv('RESILIX_API_URL','http://127.0.0.1:8010'),os.getenv('API_TOKEN',''))
def fmt(v):return '—' if v is None else str(v)
def metric(label,v):st.metric(label,fmt(v))
def metrics(items):
    for col,(label,value) in zip(st.columns(len(items)),items):
        with col:metric(label,value)
STATE_LABELS={'SUPERSEDED':'Remplacé par RF bancaire','MISSING':'Absent','STALE':'Périmé','FRESH':'Récent','BLOCKED':'Bloqué','OFFLINE_ARTIFACT':'Pièce hors ligne','INVALID_OR_UNAVAILABLE':'Invalide / indisponible'}
KIND_LABELS={'http_access':'Accès HTTP','application':'Application bancaire','stats':'Statistiques capteur','ids_observation':'Observation IDS','flow_observation':'Flux réseau','manager_observation':'Observation Wazuh','analysis_observation':'Observation AMiner'}
def table(items):
    if items:st.dataframe(pd.DataFrame(items),use_container_width=True,hide_index=True)
    else:st.write('Aucune donnée disponible dans ce périmètre.')
def chart(fig,key,height=310):
    studio_chart(fig,key,height=height)

def pipeline_panel(d):
    p=d['pipeline']; sources=p['sources']; windows=p['windows']; live=d['health']['pipeline']['availability']=='FRESH'
    metrics([('Observations · fenêtres',sum(sum(w[s] for s in ('nginx','application','suricata','tstat','wazuh','aminer')) for w in windows) if windows else None),('Fenêtres disponibles',p['window_count']),('Sources avec données',sum((s['records_in_windows'] or 0)>0 for s in sources) if windows else None),('Collecte', 'Récent' if live else 'À vérifier')])
    st.write('Fenêtres de 30 s · 15 dernières minutes disponibles.')
    a,b=st.columns([1.7,1])
    with a:
        st.subheader('Activité observée')
        if windows:
            frame=pd.DataFrame(windows);frame['start_utc']=pd.to_datetime(frame['start_utc'],utc=True)
            chart(px.bar(frame,x='start_utc',y=['nginx','application','suricata','tstat','wazuh','aminer'],labels={'start_utc':'UTC','value':'Observations','variable':'Source'},color_discrete_sequence=COLORS),'soc_activity')
        else:st.info('Pas de série fraîche disponible.')
    with b:
        st.subheader('Sources de télémétrie')
        available=[{'Source':s['source'],'Observations':s['records_in_windows']} for s in sources if s['records_in_windows'] is not None]
        if available:
            source_frame=pd.DataFrame(available).sort_values('Observations')
            fig=px.bar(source_frame,x='Observations',y='Source',orientation='h',text='Observations',color_discrete_sequence=COLORS)
            fig.update_traces(textposition='auto');chart(fig,'soc_sources')
        else:st.info('Collecte non confirmée.')
    with st.expander('Journal des observations'):
        st.subheader('Dernières observations normalisées')
        st.write('Métadonnées minimales · 100 dernières observations au maximum · pas de données brutes ni de secrets.')
        table([{'Heure UTC':e['utc'],'Source':e['source'],'Type':KIND_LABELS.get(e['kind'],e['kind']),'Statut HTTP':e['http_status'],'Contrôle santé':('Oui' if e['health_check'] else 'Non') if e['health_check'] is not None else '—'} for e in reversed(p['events'])])

def archive_ai_panel(d,performance=False):
    v=d['v81']; rf=d['rf']; current=v['current_scores']; hist=v['history']['scores']; smoke=rf['smoke_scores']
    st.subheader('V8.1 · analyse proactive expérimentale')
    st.write('Observations réelles de la banque fictive · expérience rétrospective · couverture non certifiée. Ce score n’est ni une probabilité calibrée, ni une alerte.')
    latest=max(current,key=lambda x:x['window_end_utc']) if current else None
    metrics([('Dernier score de la fenêtre disponible',f"{latest['score']:.6f}" if latest else None),('Fenêtres actives admissibles',v['eligible_active_windows']),('Scores historisés',v['history_score_count']),('Latence fin de fenêtre → score',f"{latest['delay_seconds']:.1f} s" if latest and latest['delay_seconds'] is not None else None)])
    if hist:
        frame=pd.DataFrame(hist);frame['window_end_utc']=pd.to_datetime(frame['window_end_utc'],utc=True)
        st.write('Historique local (100 fenêtres uniques au maximum, dernière révision) · les points anciens ne sont pas des scores en direct.')
        chart(px.scatter(frame,x='window_end_utc',y='score',labels={'window_end_utc':'Fin de fenêtre UTC','score':'Score brut'},color_discrete_sequence=COLORS),'v81_history')
        if performance:
            a,b=st.columns(2)
            with a:chart(px.bar(frame,x='window_end_utc',y='inference_ms',labels={'window_end_utc':'Fin de fenêtre UTC','inference_ms':'Transformation + inférence (ms)'},color_discrete_sequence=COLORS),'v81_inference')
            with b:chart(px.bar(frame,x='window_end_utc',y='delay_seconds',labels={'window_end_utc':'Fin de fenêtre UTC','delay_seconds':'Délai (s)'},color_discrete_sequence=COLORS),'v81_delay')
        table(hist[-20:])
    else:
        st.info('Aucun historique V8.1 lisible.')
        if current:table(current)
    st.subheader('RF bancaire · archives expérimentales')
    batches=d.get('rf_experimental_archive')
    if batches is None:st.write('Historique de capture indisponible sur cette instance.')
    else:
        st.write('Vingt derniers lots au maximum, sans certification des entrées.')
        table([{'Fin UTC':b['capture_end_utc'],'Calcul UTC':b['scored_utc'],'Flux':b['scored_flows'],
                'Prédictions DDoS':sum(s['label']=='DDoS' for s in b['scores']),'Durée du lot (ms)':b['batch_inference_ms']} for b in batches])
    st.divider();st.subheader('Random Forest E0 · test hors ligne uniquement')
    st.write('Résultats synthétiques hors ligne. Les flux bancaires expérimentaux sont affichés dans IA & SOC.')
    metrics([('Modèle chargé (rapport RF récent)', 'Vérifié' if rf['model_loaded'] is True else 'Non confirmé'),('Colonnes candidates (capture récente)',rf['candidate_feature_count']),('Écarts de référence (test)',rf['different_features']),('Caractéristiques certifiées',0)])
    table([{'Classe de test':r['label'],'Score brut':r['score'],'Inférence (ms)':r['inference_ms'],'Date UTC':r['scored_utc']} for r in smoke])
    if smoke:st.write('Origine : trace TCP synthétique · test de fonctionnement uniquement · classification BENIGN/DDoS, score brut non calibré.')
    else:st.info('Aucun résultat synthétique disponible.')
    if performance:st.write('MTTD/lead time et performances prédictives : non mesurés sur la banque. Les mesures ci-dessus ne constituent pas un benchmark opérationnel.')

# RESILIX_V81_SYNC_REVIEW_V1
def v81_capture_candidate(d, review, context):
    # Capture is performed by the independent local journal worker.
    pass

def v81_review_journal():
    st.subheader('Préalertes à examiner')
    try: journal=bank_review.entries()
    except (OSError,sqlite3.Error):st.error('Journal indisponible.');return
    if not journal:st.info('Aucune préalerte enregistrée par le service de revue.');return
    table([{'Fenêtre UTC':e['review']['candidate']['trigger_window_utc'],'Score':e['review']['candidate']['trigger_score'],'État':e['decision'],'Alerte associée':e['alert_id'] or '','Qualifiée SOC':'✓' if (e['alert_id'] or '').startswith('ALT-LIVE-') else ''} for e in journal.values()])
    keys=list(journal)
    selected=st.session_state.get('review_context')
    k=st.selectbox('Dossier',keys,index=keys.index(selected) if selected in keys else 0,format_func=lambda k:journal[k]['review']['candidate']['trigger_window_utc']+' · '+k[:12],key='review_picker')
    st.session_state['review_context']=k
    def open_investigation():
        st.session_state['review_context']=k
        st.session_state['studio_nav']='IA & SOC'
        st.session_state['soc_mode']='Investigation des préalertes'
    if st.session_state.get('soc_mode')!='Investigation des préalertes':
        st.button('Ouvrir dans IA & SOC',on_click=open_investigation,key='open_review_'+k)
    e=journal[k]
    try:alerts=client().get('/api/v1/alerts')
    except APIError:alerts=[]
    possible=bank_review.matches(e,alerts)
    st.info('La concordance temporelle est un indice, pas une preuve. Vérifier une source indépendante avant association. Aucune action automatique.')
    options=['À examiner','En investigation','Non corroborée','Alerte SOC associée']
    if e['decision'] not in options:
        st.info('Décision enregistrée. Poursuivre dans Studio React.')
        return
    with st.form('persistent_review_'+k):
        decision=st.selectbox('Décision locale',options,index=options.index(e['decision']))
        ids=[None]+[a['alert_id'] for a in possible]
        aid=st.selectbox('Alerte SOC concordante',ids,index=ids.index(e['alert_id']) if e['alert_id'] in ids else 0)
        notes=st.text_area('Justification et références des preuves (sans secrets)',value=e['notes'],max_chars=4000)
        if st.form_submit_button('Enregistrer la revue'):
            try:bank_review.save(k,decision,notes,aid,alerts);st.rerun()
            except (ValueError,OSError,sqlite3.Error) as exc:st.error(str(exc))
    if e['alert_id'] and (e['alert_id'] in [a['alert_id'] for a in possible] or e['alert_id'].startswith('ALT-LIVE-')):
        def open_soc():
            st.session_state['studio_nav']='IA & SOC'
            st.session_state['soc_mode']='Alertes et qualification'
            st.session_state['review_context']=k
            st.session_state['soc_alert']=e['alert_id']
        st.button('Ouvrir la qualification SOC',on_click=open_soc)
    from app import prealert_panel
    prealert_panel.render(st,client,k,e)
    st.download_button('Exporter la revue',json.dumps(e,ensure_ascii=False,indent=2),file_name='revue_'+k[:12]+'.json')

def v81_historical_crossings(d):
    with st.expander('Franchissements historiques visibles (non qualifiés rétroactivement)'):
        threshold=V81_THRESHOLD
        table([{'Fenêtre UTC':r['window_end_utc'],'Score':r['score'],'Calcul UTC':r['scored_utc'],'Qualification passée':'Non établie par le score seul'} for r in reversed(d['v81']['history']['scores']) if r['score']>threshold])

def ai_panel(d,performance=False):
    v=d['v81']; rf=d['rf']; current=v['current_scores']
    threshold=V81_THRESHOLD
    rows=science.observations(current,pd.Timestamp(d['generated_utc']),threshold)
    fresh=[r for r in rows if r['recent']]
    latest=fresh[-1] if fresh else None
    st.subheader('Analyse proactive V8.1')
    health=d['health']['v81']['availability']
    state='Expérimental' if latest else ('Aucun score récent' if health=='FRESH' else 'Rapport '+STATE_LABELS.get(health,'indisponible').lower())
    review = d.get('v81_review') or {}
    if review and (review.get('threshold') != threshold or review.get('hold_seconds') != V81_HOLD):
        st.error('Politique de préalerte incohérente avec le contrat gelé. Qualification bloquée.')
        review = dict(status='BLOCKED', blockers=['Seuil ou maintien différent du contrat gelé'])
    context=d.get('v81_audit_context') or {}
    st.write('Référence commune des trois blocs : '+d['generated_utc']+' · audit '+str(context.get('audit_utc') or 'indisponible'))
    if context.get('aligned') is not True:
        review=dict(status='BLOCKED',blockers=['Synchronisation audit/scorer en cours ou API à actualiser'],candidate=None,timeline=[])
    if review.get('status')=='REVIEW_CANDIDATE':
        c=review.get('candidate') or {}
        if (not latest or c.get('window_end_utc')!=latest['window_end_utc']
                or c.get('scored_utc')!=latest['scored_utc'] or c.get('score')!=latest['score']
                or c.get('audit_utc') is None or pd.Timestamp(c['audit_utc'])!=pd.Timestamp(context['audit_utc'])):
            review=dict(status='BLOCKED',blockers=['Synchronisation de la preuve avec le score en attente'],candidate=None,timeline=[])
    # The read-only API is authoritative for qualification, not the graph.
    verified = {r['window_end_utc']:r for r in review.get('timeline', [])} if review.get('status') != 'BLOCKED' else {}
    for r in rows:
        evidence = verified.get(r['window_end_utc'], {})
        r['prioritaire'] = bool(r['recent'] and evidence.get('score') == r['score'] and evidence.get('scored_utc') == r['scored_utc'] and evidence.get('priority') is True)
    history = v['history']['scores']
    displayed = latest or (history[-1] if history else None)

    display_state = (
        'Historique expérimental'
        if not latest and displayed
        else state
    )

    if review.get('status') == 'BLOCKED':
        display_state='Synchronisation / contrôles en cours'
    candidate = review.get('candidate')
    if (latest and review.get('status') == 'REVIEW_CANDIDATE' and candidate
            and pd.Timestamp(candidate['window_end_utc']) == pd.Timestamp(latest['window_end_utc'])
            and candidate.get('score') == latest['score']):
        display_state = 'Préalerte expérimentale'
    metrics([
        ('État', display_state),
        ('Score de fenêtre', f"{displayed['score']:.6f}" if displayed else None),
        ('Latence de disponibilité',
         f"{displayed['delay_seconds']:.1f} s"
         if displayed and displayed['delay_seconds'] is not None
         else None)
    ])

    if displayed:
        metrics([
            ('Scores historisés', v.get('history_score_count')),
            ('Seuil de décision', f"{threshold:.6f}"),
            ('Dernière fenêtre UTC',
             pd.Timestamp(displayed['window_end_utc']).strftime('%H:%M:%S'))
        ])

    if not latest and displayed:
        st.write(
            'Dernier score historique disponible. '
            'Aucun nouveau score récent.'
        )

    if not latest:
        st.write('Le direct affiche les fenêtres actives rapprochées dont la clôture remonte à 180 s au maximum.')
        history=v['history']['scores']
        if history:
            previous=history[-1]
            delay=previous['delay_seconds']
            timing=f" · délai de {delay:.1f} s" if delay is not None else ''
            st.markdown(f"**Historique V8.1** · fenêtre du {pd.Timestamp(previous['window_end_utc']):%d/%m/%Y à %H:%M:%S} UTC · score {previous['score']:.6f}{timing}")
    st.write(f"Seuil strict {threshold:.16f} · maintien maximal 120 s, sous réserve de fraîcheur et de continuité · {len(rows)-len(fresh)} fenêtres différées ou anciennes · {fmt(v.get('history_score_count'))} scores historisés, révisions incluses.")
    if latest:st.write(f"Fenêtre UTC {latest['window_end_utc']} · âge {latest['age_s']} s · couverture partielle")
    if fresh:
        frame=pd.DataFrame(fresh);frame['window_end_utc']=pd.to_datetime(frame['window_end_utc'],utc=True)
        fig=px.scatter(frame,x='window_end_utc',y='score',symbol='prioritaire',labels={'window_end_utc':'Fin de fenêtre UTC','score':'Score brut','prioritaire':'Priorité expérimentale vérifiée'},color_discrete_sequence=COLORS)
        fig.add_hline(y=threshold,line_dash='dot',line_color=COLORS[2])
        fig.update_yaxes(range=[0, 1])
        chart(fig,'v81_current')
        if any(r['raw_threshold'] for r in fresh):
            st.write('Franchissement brut observé. Seule la qualification expérimentale ci-dessous confirme une préalerte admissible.')
        if performance:
            chart(px.bar(frame,x='window_end_utc',y='inference_ms',labels={'window_end_utc':'Fin de fenêtre UTC','inference_ms':'Inférence (ms)'},color_discrete_sequence=COLORS),'v81_current_ms')
    if history:
        with st.expander('Historique des scores V8.1', expanded=not bool(latest)):
            historical = pd.DataFrame(history[-20:])
            historical['window_end_utc'] = pd.to_datetime(
                historical['window_end_utc'], utc=True
            )

            fig_history = px.line(
                historical,
                x='window_end_utc',
                y='score',
                markers=True,
                labels={
                    'window_end_utc': 'Fin de fenêtre UTC',
                    'score': 'Score brut V8.1'
                },
                color_discrete_sequence=COLORS
            )

            fig_history.add_hline(
                y=threshold,
                line_dash='dot',
                line_color=COLORS[2]
            )

            fig_history.update_yaxes(range=[0, 1])

            chart(fig_history, 'v81_history_display')

            table([
                {
                    'Fenêtre UTC': r['window_end_utc'],
                    'Score V8.1': round(r['score'], 6),
                    'Délai (s)': r['delay_seconds']
                }
                for r in reversed(history[-20:])
            ])

            st.write(
                'Dernières fenêtres historisées disponibles. '
                'Résultats expérimentaux, couverture partielle.'
            )

    st.markdown('**Préalerte V8.1 · qualification expérimentale**')
    status = review.get('status')
    labels = {'BLOCKED':'Contrôles en attente', 'NO_SCORE':'Aucun score',
              'NO_RECENT_SCORE':'Aucun score récent', 'BELOW_THRESHOLD':'Pas de priorité récente',
              'REVIEW_CANDIDATE':'Signal expérimental à examiner'}
    st.write(labels.get(status, 'API à actualiser') + ' · couverture non certifiée · aucune action automatique')
    st.write('Maintien : au maximum 120 s après un franchissement strict, interrompu par une fenêtre manquante ou non récente. Ce n’est pas une exigence de 120 s consécutives au-dessus du seuil.')
    with st.expander('Pourquoi aucune nouvelle préalerte ?'):
        st.write('État du calcul :', v.get('scorer_status') or 'Indisponible')
        st.write('États des fenêtres :', v.get('window_states') or {})
        st.write('Motifs de rejet :', v.get('reasons') or {})
        st.write('Une fenêtre vide ou non réconciliée n’est pas un score nul. Les scores archivés ne déclenchent pas de nouvelle préalerte.')
    for reason in review.get('blockers', []):
        st.write(reason)
    candidate = review.get('candidate')
    if status == 'REVIEW_CANDIDATE' and candidate:
        st.warning('Préalerte expérimentale : qualification humaine nécessaire. Ne constitue pas une attaque confirmée.')
        metrics([('Score déclencheur', f"{candidate['trigger_score']:.6f}"),
                 ('Score courant', f"{candidate['score']:.6f}"),
                 ('Seuil strict', f"{review['threshold']:.6f}")])
        st.write('Fenêtre déclencheuse UTC : '+candidate['trigger_window_utc']+
                   ' · calcul UTC : '+candidate['trigger_scored_utc'])
        st.download_button('Exporter la preuve V8.1 (expérimentale)',
                           json.dumps(review, ensure_ascii=False, indent=2),
                           file_name='v81_prealerte_'+candidate['candidate_id'][:12]+'.json',
                           mime='application/json', key='v81_review_export')
        st.write('Examiner les observations concordantes dans Alertes et qualification. Le parcours GRC/OPA/SOAR existant reste soumis à une qualification explicite.')
    with st.expander('Diagnostic de couverture V8.1'):
        st.write('Audit des quatre capteurs natifs ; Nginx et application restent visibles dans la télémétrie générale. La couverture n’est pas certifiée.')
        if context.get('aligned') is not True:
            st.warning('Audit et scorer non synchronisés : les chiffres de cet audit ne qualifient pas le score affiché.')
        st.write('Audit UTC : '+str(context.get('audit_utc') or '—')+' · audit consommé : '+str(context.get('score_audit_utc') or '—'))
        st.write('Clôture audit UTC : '+str(context.get('cutoff_utc') or '—'))
        table([{'Source':r['source'],'Capteur actif':r['container_running'],
                'Lecture utilisable':r['read_usable'],'Chevauchement stable':r['stable_overlap'],
                'Observations natives':r['native_count'],'Observations SQLite':r['sqlite_count']} for r in context.get('sources',[])])
        st.write('Zéros certifiés autorisés :',fmt(context.get('authorized_zero_count')))
        st.write('Fenêtres avec 12 caractéristiques observées (non certifiées) :',fmt(context.get('observed_12_features')))
        st.write('Fenêtres de l’audit :',fmt(context.get('window_count')))
    v81_capture_candidate(d,review,context)
    v81_historical_crossings(d)

    with st.expander('Random Forest · résultats et détails'):
        st.subheader('Random Forest E0')
        bank=rf.get('bank_experiment') or {}
        st.write(f"Flux avec données · {fmt(bank.get('data_bearing_flows'))}   |   Connexions en quarantaine · {fmt(bank.get('quarantined_tuples'))}   |   Pertes · {fmt(bank.get('drops'))}")
        current_scores = bank.get('scores') or []
        archive = d.get('rf_experimental_archive')

        # Regrouper les lots historiques et le lot courant sans doublons.
        unique_batches = {}
        for batch in (archive or []) + ([bank] if current_scores else []):
            if batch.get('scores') and batch.get('capture_end_utc'):
                key = (batch['capture_end_utc'], batch.get('scored_utc'))
                unique_batches[key] = batch

        batches = sorted(
            unique_batches.values(),
            key=lambda b: b['capture_end_utc'],
            reverse=True
        )

        scores = [
            score
            for batch in batches
            for score in batch['scores']
        ]

        benign = sum(r['label'] == 'BENIGN' for r in scores)
        ddos = sum(r['label'] == 'DDoS' for r in scores)

        states = {
            'BANK_EXPERIMENT_SCORED': 'Expérimental',
            'CAPTURING': 'Collecte',
            'NO_DATA_BEARING_FLOWS': 'En attente de flux',
            'CAPTURE_QUALITY_BLOCKED': 'Qualité insuffisante',
            'BLOCKED_CAPTURE': 'Capture indisponible',
            'BLOCKED_MODEL': 'Modèle indisponible',
            'STOPPED': 'Arrêté',
            'UNAVAILABLE': 'Indisponible'
        }

        current_state = states.get(bank.get('status'), 'Indisponible')
        display_state = current_state

        if scores and bank.get('status') in (
            'NO_DATA_BEARING_FLOWS',
            'CAPTURING',
            'BANK_EXPERIMENT_SCORED'
        ):
            display_state = 'Expérimental'

        metrics([
            ('Modèle', 'Vérifié' if bank.get('model_loaded') or rf['model_loaded'] is True else 'Non confirmé'),
            ('Scoring bancaire', display_state),
            ('Flux scorés', len(scores) if archive is not None or scores else None)
        ])

        if scores:
            metrics([
                ('Classe DDoS (modèle)', ddos),
                ('Classe BENIGN (modèle)', benign),
                ('Flux du lot courant', bank.get('scored_flows'))
            ])

            latest_batch = batches[0]

            st.write(
                "Cumul des lots bancaires disponibles dans l'archive récente "
                "· classifications expérimentales"
            )

            st.write(
                "Capture actuelle : " + current_state
                + " · Dernier lot analysé : "
                + latest_batch['capture_end_utc']
            )

            table([
                {
                    'Date UTC': batch['capture_end_utc'],
                    'Classe du modèle': r['label'],
                    'Score DDoS brut': round(r['score'], 6) if isinstance(r.get('score'), (int, float)) else None
                }
                for batch in batches
                for r in batch['scores']
            ])
        else:
            st.write('Aucun flux bancaire analysé disponible dans les lots consultés.')
        with st.expander('Qualité et disponibilité IA'):
            st.write('V8.1 : résultat expérimental, non assimilable à une alerte. RF : équivalence CICIDS2017 et représentativité non démontrées.')
            st.write('Caractéristiques RF candidates :',fmt(rf['candidate_feature_count']))
            st.write('Caractéristiques RF certifiées : 0')
            st.write('Les résultats synthétiques et comparaisons historiques sont dans Archives et validation.')


def readiness_panel():
    import time
    from datetime import datetime
    st.subheader('Qualification SOC en continu')
    try:
        path=ROOT/'demo_lab/sensors/runtime/soc_live_readiness/latest.json'
        if path.stat().st_size>2000000:raise ValueError('size')
        d=json.loads(path.read_text(encoding='utf-8'))
        ts=datetime.fromisoformat(d['generated_utc'])
        if ts.tzinfo is None or not -5<=time.time()-ts.timestamp()<=180 or d.get('scope')!='LOCAL_SIMULATED_SOC_READINESS':raise ValueError('scope or freshness')
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        st.write('Supervision des qualifications indisponible.');return
    s=d.get('signals') or {}
    labels={'application_refusals':'Refus application','http_5xx':'Erreurs HTTP 5xx','suricata_review':'Signaux IDS','wazuh_review':'Signaux Wazuh hors relais IDS','aminer_review':'Signaux AMiner hors apprentissage','tstat_incomplete':'Flux TCP incomplets'}
    st.write('Signaux à examiner · fenêtre de collecte récente · '+d['generated_utc'])
    table([{'Signal':label,'Nombre observé':s.get(k)} for k,label in labels.items()])
    metrics([('Alertes qualifiées récentes',d.get('recent_qualified_alerts')),('Revue de crise automatique','Activée' if d.get('auto_crisis_review') else 'Désactivée')])
    decisions=d.get('decisions') or []
    table([{'Alerte':r.get('alert_id'),'Gravité':r.get('severity'),'Risque':r.get('risk_id'),'Décision OPA':r.get('action'),'Suivi':r.get('status')} for r in decisions if isinstance(r,dict)])
    rf=d.get('rf') or {}
    with st.expander('État de la capture et de la qualification'):
        st.write('Capture RF :',fmt(rf.get('status')),'— trames :',fmt(rf.get('frames')))
        st.write('État qualification :',fmt(d.get('status')))


def incident_queue(api):
    alerts=api.get('/api/v1/alerts')
    incidents=api.get('/api/v1/dashboard/incidents',limit=100,offset=0)
    if not isinstance(alerts,list) or not isinstance(incidents,list):raise ValueError('format')
    critical=sum(i.get('severity')=='critical' for i in incidents)
    st.subheader('Centre de traitement SOC')
    metrics([('Alertes enregistrées',len(alerts)),('Dossiers affichés',len(incidents)),('Dossiers critiques',critical)])
    with st.expander('Signaux et qualification en continu'):
        readiness_panel()
    st.write('Dossiers persistés, toutes origines · 100 incidents au maximum · lecture backend actualisée.')
    with st.expander('Liste et suivi des dossiers'):
        if page=='Overview' and incidents:
            progress=[]
            for item in incidents[:5]:
                key=quote(item['incident_id'],safe='')
                try:
                    state=api.get('/api/v1/incidents/'+key+'/status')
                    dec=api.get('/api/v1/dashboard/incidents/'+key+'/evaluation')['opa_decision']
                    progress.append({'Dossier':item['incident_id'],'Escalade OPA':dec.get('escalation_required'),
                                     'Livraison':state.get('dispatch_status'),'Workflow':state.get('workflow_status'),
                                     'Revue humaine':(state.get('decision') or {}).get('decision','Sans décision')})
                except (APIError,ValueError,TypeError,KeyError,AttributeError):
                    progress.append({'Dossier':item['incident_id'],'Workflow':'Lecture indisponible'})
            st.write('Suivi des cinq derniers dossiers au maximum · simulations')
            table(progress)
        table([{'Incident':i.get('incident_id'),'Gravité':i.get('severity'),'Service':i.get('service_id'),'Date UTC':i.get('timestamp')} for i in incidents[:20]])
    return incidents


def case_status(api,iid,continuity=False):
    key=quote(iid,safe='')
    state=api.get('/api/v1/incidents/'+key+'/status')
    evaluation=api.get('/api/v1/dashboard/incidents/'+key+'/evaluation')
    dec=evaluation['opa_decision']; ctx=evaluation['context']; decision=state.get('decision') or {}
    metrics([('Escalade OPA','Requise' if dec.get('escalation_required') is True else 'Non requise' if dec.get('escalation_required') is False else 'Non confirmée'),('Livraison n8n',state.get('dispatch_status')),('Workflow',state.get('workflow_status')),('Revue humaine',decision.get('decision','En attente'))])
    metrics([('Risque',ctx.get('risk_id')),('RTO (min)',ctx.get('rto_minutes')),('RPO (min)',ctx.get('rpo_minutes'))])
    if continuity:
        st.subheader('Mesure de continuité recommandée')
        st.write(ctx.get('workaround') or 'Non renseignée')
        st.write('Exécution autorisée :', 'Non' if dec.get('execution_allowed') is False else 'Non confirmée')
    if state.get('approval_expires_at'):st.write('Échéance UTC : '+state['approval_expires_at'])
    with st.expander('Détails de la décision OPA'):
        st.json(dec)
    return state


# Actions use the existing authenticated API and the existing repository's
# atomic claim. Refresh is strictly read-only; no implicit POST or retries.
def dispatch_eligible(state):
    return (state.get('simulation') is True and state.get('execution_allowed') is False
            and state.get('dispatch_status') in ('pending','disabled')
            and state.get('dispatch_started_at') is None)


def review_eligible(state):
    return (state.get('simulation') is True and state.get('execution_allowed') is False
            and state.get('dispatch_status')=='accepted'
            and state.get('workflow_status') in ('acknowledged','awaiting_approval')
            and state.get('decision') is None)


def escalation_form(api, prefix):
    st.subheader('Qualification et escalade')
    alerts=api.get('/api/v1/alerts')
    if not alerts:
        st.write('Aucune alerte qualifiée enregistrée.')
        return
    choices={a['alert_id']:a for a in alerts}
    if st.session_state.get(prefix+'_alert') not in choices:
        st.session_state.pop(prefix+'_alert',None)
    aid=st.selectbox('Alerte SOC enregistrée',list(choices),key=prefix+'_alert',format_func=lambda k:f"{k} · {choices[k]['severity']} · {choices[k]['attack_type']}")
    alert=choices[aid]
    if prefix=='soc' and alert.get('simulation') is True and aid.startswith('ALT-LIVE-'):
        with st.expander('Revue des précurseurs du portail'):
            st.write('Proximité temporelle uniquement. Vérifier le service, la chronologie, une seconde source et les causes légitimes avant toute évaluation. Préparer les contacts PCA sans activer de mesure.')
            end=pd.Timestamp(alert['timestamp'])
            signals=api.get('/api/v1/live/overview')['v81']['history']['scores']
            matches=[s for s in signals if end-pd.Timedelta(minutes=5)<=pd.Timestamp(s['window_end_utc'])<=end and pd.Timestamp(s['scored_utc'])<=end]
            table(matches)
            if matches and st.button('Consigner la revue de contexte en session',key='link_'+aid):
                receipt=dict(alert_id=aid,scope='EXPERIMENTAL_CONTEXT_ONLY',signals=matches,execution_allowed=False)
                if receipt not in st.session_state.receipts:
                    st.session_state.receipts.append(receipt)
                st.success('Contexte lié à la preuve de session. Aucune décision déclenchée.')
    st.write('Horodatage source : '+str(alert.get('timestamp','—'))+' · dossier de simulation' if alert.get('simulation') is True else 'Origine à examiner')
    iid=incident_id(alert)
    cases=api.get('/api/v1/dashboard/incidents',limit=100,offset=0)
    existing=next((i for i in cases if i.get('alert_id')==aid),None)
    if existing:
        st.info('Incident existant : '+existing['incident_id']+' · consulter le suivi SOAR.')
        return
    if st.button('Évaluer GRC / OPA',key=prefix+'_evaluate'):
        evaluation=api.post('/api/v1/grc/incidents/evaluate',{'alert_id':aid,'incident_id':iid})
        st.session_state.evaluations[iid]=evaluation
    evaluation=st.session_state.evaluations.get(iid)
    if not evaluation:return
    ctx=evaluation['context']; dec=evaluation['opa_decision']; payload=evaluation.get('soar_payload')
    metrics([('Risque',ctx.get('risk_id')),('RTO (min)',ctx.get('rto_minutes')),('RPO (min)',ctx.get('rpo_minutes')),('Escalade','Requise' if dec.get('escalation_required') is True else 'Non requise')])
    st.write(dec.get('reason',''))
    if (payload and payload.get('alert_id')==aid and payload.get('incident_id')==iid
            and payload.get('simulation') is True and payload.get('human_approval_required') is True
            and dec.get('escalation_required') is True and dec.get('execution_allowed') is False):
        if st.button('Créer le dossier et transmettre à SOAR',key=prefix+'_create',type='primary'):
            api.post('/api/v1/incidents',payload)
            st.session_state.evaluations.pop(iid,None)
            st.rerun()


def soar_console():
    try:
        api=client()
        enabled=os.getenv('SOAR_DISPATCH_ENABLED','false').lower()=='true'
        st.write('Dispatch configuré dans cette session : '+('Activé' if enabled else 'Désactivé')+' · mode simulation')
        st.subheader('Pilotage des incidents')
        incidents=api.get('/api/v1/dashboard/incidents',limit=100,offset=0)
        if incidents:
            iid=st.selectbox('Dossier SOAR',[r['incident_id'] for r in incidents],key='soar_control_case')
            base='/api/v1/incidents/'+quote(iid,safe='')
            def status_panel():
                try:case_status(api,iid,True)
                except (APIError,ValueError,KeyError,TypeError):st.error('Statut indisponible.')
            if auto and hasattr(st,'fragment'):st.fragment(run_every='15s')(status_panel)()
            else:status_panel()
            state=api.get(base+'/status')
            if enabled and dispatch_eligible(state):
                if st.button('Déclencher la revue de crise n8n',key='soar_send_once',type='primary'):
                    fresh=api.get(base+'/status')
                    if dispatch_eligible(fresh):
                        payload=api.get(base)
                        if payload.get('simulation') is not True or payload.get('human_approval_required') is not True:raise ValueError('incident')
                        api.post('/api/v1/incidents',payload)
                        st.rerun()
            elif state.get('dispatch_status') in ('failed','unconfirmed'):
                st.write('Livraison non confirmée : contrôler le dossier, aucun renvoi automatique.')
            if review_eligible(state):
                st.subheader('Décision humaine')
                with st.form('soar_control_reviewer',clear_on_submit=True):
                    user=st.text_input('Compte individuel habilité')
                    password=st.text_input('Mot de passe',type='password')
                    decision=st.radio('Décision',['approved','rejected'],format_func=lambda v:'Approuver' if v=='approved' else 'Rejeter')
                    reason=st.text_area('Justification')
                    submit=st.form_submit_button('Enregistrer la décision')
                if submit:
                    if not user.strip() or not password or not reason.strip():st.error('Compte, mot de passe et justification requis.')
                    elif review_eligible(api.get(base+'/status')):
                        api.post(base+'/decision',{'decision':decision,'reason':reason,'timestamp':now(),'simulation':True},reviewer=(user,password))
                        st.rerun()
                    else:st.info('Statut modifié ; actualiser le dossier.')
            st.link_button('Consulter les exécutions n8n','http://127.0.0.1:5678')
        else:st.write('Aucun incident enregistré.')
        with st.expander('Qualification et escalade'):
            escalation_form(api,'soar')
    except (APIError,ValueError,KeyError,TypeError):st.error('Opération non confirmée. Actualiser le dossier avant toute nouvelle action.')


def live_cases(continuity=False):
    try:
        api=client();incidents=incident_queue(api)
        if incidents:
            ids=[i['incident_id'] for i in incidents]
            iid=st.selectbox('Dossier à suivre',ids,key='live_case_continuity' if continuity else 'live_case_soar')
            with st.container(border=True):
                case_status(api,iid,continuity)
        else:st.info('Aucun dossier enregistré.')
    except (APIError,ValueError,KeyError,TypeError):st.error('Lecture des dossiers indisponible.')


def refresh_cases(continuity=False):
    if auto and hasattr(st,'fragment'):
        @st.fragment(run_every='15s')
        def refresh():live_cases(continuity)
        refresh()
    else:live_cases(continuity)

def health_panel(d):
    st.subheader('Inventaire des services')
    inv=d.get('supervision')
    if inv:
        labels={'PRESENT':'Processus présent','STARTING_OR_WAITING':'Démarrage / saisie','ABSENT':'Absent','UNKNOWN':'Inconnu','RUNNING':'En cours','NOT_RUNNING':'Arrêté'}
        st.write('Inventaire UTC : '+inv['generated_utc']+' · présence du processus ≠ disponibilité fonctionnelle.')
        table([{'Service':r['service'],'Présence':labels[r['state']],'Console gérée':'Oui' if r['managed_console'] else 'Non'} for r in inv['processes']])
        table([{'Conteneur':r['service'],'État Docker':labels[r['state']]} for r in inv['containers']])
        if inv['legacy_process_present']:st.warning('Une ancienne instance de collecte ou de modèle a été repérée. Vérifier avant tout démarrage.')
    else:st.info('Inventaire absent ou périmé. Démarrer le moniteur ZIP 07-08.')
    st.subheader('Fraîcheur des rapports locaux')
    st.write('Seuil de fraîcheur : 180 s. Un rapport récent ne prouve pas qu’un service est encore actif. Le test RF synthétique est une pièce hors ligne, jamais un signal de santé live.')
    labels={'pipeline':'Live Pipeline / Splunk','features':'Feature Engineering','coverage':'Audit couverture','v81':'V8.1 qualifié','rf':'Random Forest','rf_capture':'Extracteur RF','rf_validation':'Validation RF','rf_smoke':'Test RF synthétique','rf_bank':'RF bancaire expérimental'}
    table([{'Module':labels[k],'Disponibilité':STATE_LABELS.get(r['availability'],r['availability']),'État rapporté':r['reported_state'],'Dernier rapport UTC':r['generated_utc'],'Âge (s)':r['age_seconds']} for k,r in d['health'].items()])
    st.subheader('Capteurs · dernier audit')
    table(d['pipeline']['sources'])
    st.write('La présence Docker d’OPA et n8n ne garantit pas leur disponibilité métier. Leurs opérations restent dans les espaces dédiés.')

def live_view():
    try:
        d=client().get('/api/v1/live/overview')
        if d.get('scope')!='LOCAL_BANK_SOC_READ_ONLY' or d.get('schema_version')!=1:raise ValueError('schema')
    except (APIError,ValueError,TypeError,AttributeError):
        st.error('API de supervision indisponible. Vérifie le backend et la configuration locale. Aucun résultat substitué.');return
    st.write('Dernière lecture UTC : '+d['generated_utc'])
    if page=='Overview':
        st.info('Banque fictive · Surveillance expérimentale. Les décisions de continuité nécessitent une revue humaine.')
        monitored={k:x['availability'] for k,x in d['health'].items() if k in ('pipeline','features','coverage','v81','rf_bank')}
        st.write('Rapports récents · '+str(sum(v=='FRESH' for v in monitored.values()))+'/'+str(len(monitored))+' · consulter État des services pour le détail')
        current=d['v81']['current_scores']
        last=max(current,key=lambda x:x['window_end_utc']) if current else {}
        metrics([('Préalerte V8.1', 'À examiner' if d.get('v81_review',{}).get('status')=='REVIEW_CANDIDATE' else 'Pas de signal confirmé'),('Dernier score',last.get('score')),('Latence (s)',last.get('delay_seconds')),('Sources récentes',str(sum(v=='FRESH' for v in monitored.values()))+'/'+str(len(monitored)))])
        with st.container(border=True):
            st.subheader('Activité du système')
            windows=d['pipeline']['windows']
            if windows:
                frame=pd.DataFrame(windows)
                frame['start_utc']=pd.to_datetime(frame['start_utc'],utc=True)
                chart(px.area(frame,x='start_utc',y=['nginx','application','suricata','tstat','wazuh','aminer'],labels={'start_utc':'UTC','value':'Observations','variable':'Source'},color_discrete_sequence=COLORS),'v6_overview_activity',260)
            else:st.info('Aucune série disponible.')
        with st.expander('Détail des sources et observations'):pipeline_panel(d)
        try:incident_queue(client())
        except (APIError,ValueError,KeyError,TypeError):st.info('Dossiers indisponibles.')
        with st.expander('Analyse IA détaillée'):ai_panel(d)
    elif page=='Réseau & capteurs':
        pipeline_panel(d);st.subheader('Qualité et rapprochement');table([{'Type':k,'Observations':v} for k,v in d['pipeline']['quality'].items()]);table([{'Contrôle':k,'Nombre':v} for k,v in d['coverage_audit']['counts'].items()]);table(d['pipeline']['sources'])
    elif page=='IA & SOC':
        with st.container(border=True):
            ai_panel(d)
        with st.expander('Qualification SOC en continu'):
            readiness_panel()
        if st.checkbox('Afficher la preuve du dernier rejeu WEB (hors banque)', value=False, key='bank_web_replay_evidence'):
            st.write('Canal distinct : observations historiques rejouées, jamais des scores bancaires en direct.')
            try:
                from app.exercise_surveillance import web_block
                web_block()  # Display only; no exercise launch or publication.
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                st.warning('Preuve du rejeu WEB indisponible ou incomplète.')
    elif page=='Performance IA':ai_panel(d,True)
    elif page=='État des services':health_panel(d)
    elif page=='Archives et validation':archive_ai_panel(d,True)

def business_view(mode):
    try:
        api=client();api.get('/health');alerts=api.get('/api/v1/alerts')
        if not isinstance(alerts,list):raise ValueError('alerts')
    except (APIError,ValueError):
        api=None;alerts=[]
    if mode=='Rapports':reports.render(api,alerts,api is not None);return
    if mode=='Continuité':workspaces.render('Comparaison et RTO',api,alerts);return
    if api is None:st.warning('Connexion au backend non confirmée. Aucune opération déclenchée.');return
    try:
        if mode=='Incidents':operations.incidents(api)
        elif mode=='GRC & OPA':
            sub=st.radio('Espace métier',['Évaluation GRC / BIA','Décisions OPA'],horizontal=True)
            if sub=='Décisions OPA':operations.policies(api)
            else:workspaces.render('GRC / BIA / OPA',api,alerts)
        elif mode=='SOAR':workspaces.render('SOAR et revue humaine',api,alerts)
        elif mode=='SOC historique':workspaces.render('SOC et IA',api,alerts)
        elif mode=='Recette':workspaces.render('Scénarios de recette',api,alerts)
    except (APIError,ValueError,KeyError,OSError,TypeError):st.error('Opération non confirmée. Vérifier localement avant toute répétition.')

if page=='Accueil':
    home(theme, client)
elif page=='Simulations de sécurité':
    from app import exercises
    exercises.render()
elif page=='Performance IA':
    with st.expander('Études et validation scientifique'):
        science.render()
    st.subheader('Banque locale · mesures courantes')
    if auto and hasattr(st,'fragment'):st.fragment(run_every='10s')(live_view)()
    else:live_view()
elif page=='IA & SOC':
    mode = st.radio(
        'Mode',
        ['Surveillance bancaire', 'Investigation des préalertes', 'Alertes et qualification'],
        horizontal=True,key='soc_mode'
    )

    if mode == 'Investigation des préalertes':
        st.info('Investigation locale : aucune escalade automatique.')
        v81_review_journal()
    elif mode == 'Alertes et qualification':
        try:
            escalation_form(client(), 'soc')
        except (APIError, ValueError, KeyError, TypeError):
            st.error('Alertes ou evaluation indisponibles.')
    else:
        st.write(
            'Surveillance bancaire en direct | '
            'Observations reelles | Couverture partielle'
        )

        if auto and hasattr(st, 'fragment'):
            st.write('Actualisation des données : 10 secondes')
            st.fragment(run_every='10s')(live_view)()
        else:
            live_view()

        with st.expander('Journal et traitement des préalertes'):
            if st.button('Actualiser le journal de revue', key='refresh_v81_journal'):
                st.rerun()
            v81_review_journal()

elif page=='SOAR':
    soar_console()
elif page=='Incidents':
    refresh_cases()
    with st.expander('Détails des dossiers'):
        if st.checkbox('Ouvrir les preuves',key='show_case_proofs'):business_view('Incidents')
elif page=='Continuité':refresh_cases(True)
elif page=='Archives et validation':
    archive=st.radio('Archives',['Validation des modèles','Comparaison historique / RTO','Scénarios de recette','Qualification historique'],horizontal=True)
    if archive=='Validation des modèles':live_view()
    elif archive=='Comparaison historique / RTO':business_view('Continuité')
    elif archive=='Qualification historique':business_view('SOC historique')
    else:business_view('Recette')
elif page in LIVE:
    if auto and hasattr(st,'fragment'):st.fragment(run_every='10s')(live_view)()
    else:
        if auto:st.write('Version Streamlit sans fragments : actualisation manuelle disponible.')
        live_view()
else:business_view(page)
st.markdown('<div class="soc-footer">RESILIX AI · Centre opérationnel bancaire</div>',unsafe_allow_html=True)

