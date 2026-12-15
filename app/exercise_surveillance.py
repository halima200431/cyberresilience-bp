"""IA & SOC -> Surveillance bancaire: isolated exercise channel, shown beside the bank results.

Read-only display of the scores computed by the exercise worker (real V8.1 and RF E0 inference)
plus the existing exercise controls. Nothing is hard-coded: every value comes from the run files.
The bank counters above this block are never mixed with these experimental counters.
"""
from datetime import datetime, timezone
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from app.components.charts import COLORS, show
from simulation import exercise as ex, prealert

EXPERIMENTAL = 'Exercice isolé · traces annotées préenregistrées · hors banque'


def when(t):
    if t is None:
        return '—'
    if isinstance(t, str):
        return t.replace('T', ' ')
    return datetime.fromtimestamp(t, timezone.utc).strftime('%d/%m/%Y %H:%M:%S')


def latest(kind):
    for path in ex.history():
        state = ex.read(path)
        if state and state.get('kind') == kind:
            return path.parent, state
    return None, None


def cards(items, widths=None):
    for col, (label, value) in zip(st.columns(widths or len(items)), items):
        col.metric(label, '—' if value is None else value)


def provenance(state):
    c = state.get('contract') or {}
    st.caption(f"Provenance : {EXPERIMENTAL} · run {state['run_id'][:12]} · modèle SHA-256 {str(c.get('model', '—'))[:16]}… · "
               f"{len(c.get('sources') or {})} source(s) vérifiée(s) par SHA-256 · simulation=true · execution_allowed=false · "
               "independent_test=false (jeu de test historique déjà exploité)")


def web_block():
    st.markdown('#### Analyse proactive V8.1 · canal expérimental')
    folder, state = latest('WEB')
    if not folder:
        st.caption('Aucun exercice WEB. Démarrer une simulation WEB ci-dessous.')
        return
    rows = ex.events(folder)[:state.get('completed', 0)]
    contract = state.get('contract') or {}
    threshold = contract.get('threshold')
    found = list(prealert.detect(rows, contract)) if rows else []
    ok = [a for a in found if a['admissible']]
    last = rows[-1] if rows else None
    status = 'Préalerte expérimentale' if ok else ('Veille' if rows else state.get('status'))
    cards([('État · exercice WEB', status),
           ('Dernier score calculé', f"{last['scores']['V8.1']:.6f}" if last else None),
           ('Seuil de décision V8.1', repr(threshold) if threshold is not None else None)], [1.45, 1, 1.25])
    cards([('Calcul fenêtre → score', f"{last['processing_ms']:.1f} ms" if last else None),
           ('Scores calculés', len(rows)),
           ('Dernière fenêtre analysée UTC', when(last['historical']) if last else None)])
    cards([('Franchissements stricts', sum(r['inference']['event']['raw_priority'] for r in rows)),
           ('Fenêtres sous maintien 120 s', sum(r['decisions']['V8.1'] and not r['inference']['event']['raw_priority'] for r in rows)),
           ('Préalertes admissibles', len(ok))])
    st.caption(f"Exécution {state.get('status')} · {state.get('phase', '')} · trace {state.get('scenario', '—')}. "
               "Rejeu chronologique : le délai affiché est le calcul transformation + inférence, pas la latence de collecte bancaire.")
    if rows:
        fig = go.Figure()
        for i, name in enumerate(dict.fromkeys(r['scenario'] for r in rows)):
            part = [r for r in rows if r['scenario'] == name]
            fig.add_scatter(x=[r['logical_s'] for r in part], y=[r['scores']['V8.1'] for r in part], mode='lines+markers',
                            name=f'V8.1 · {name}', line=dict(color=COLORS[i % len(COLORS)]))
            cross = [r for r in part if r['inference']['event']['raw_priority']]
            fig.add_scatter(x=[r['logical_s'] for r in cross], y=[r['scores']['V8.1'] for r in cross], mode='markers',
                            name=f'Franchissement · {name}', marker=dict(symbol='diamond', size=9, color=COLORS[2]))
        fig.add_hline(y=threshold, line_dash='dot', line_color=COLORS[1], annotation_text='Seuil V8.1 gelé')
        fig.add_vline(x=0, line_dash='dash', line_color=COLORS[3], annotation_text='T0 annoté (évaluation)')
        fig.update_layout(xaxis_title='Secondes relatives au début annoté T0 (horloge de la trace)', yaxis_title='Score brut (non calibré)')
        fig.update_yaxes(range=[-.03, 1.05])
        show(fig, 'surv_ex_web_' + folder.name, 320)
    for a in found:
        if a['admissible']:
            st.warning(f"**État : Préalerte expérimentale** · Score : {a['score']:.6f} · Seuil : {threshold!r}\n\n"
                       f"{a['message']} Trace {a['scenario']} · fenêtre close {when(a['historical'])} UTC (horloge historique) · "
                       f"maintien jusqu'à {when(a['hold_until'])} · calcul disponible {a['available_utc']} (horloge réelle).")
            st.caption('Corroboration au même instant (non requise) : ' +
                       ', '.join(f"{k} {'oui' if v else 'non'}" for k, v in a['corroboration'].items()))
        else:
            st.error(f"Franchissement non admissible, non promu ({a['scenario']}) : {', '.join(a['failed_checks'])}")
    if ok:
        lead = prealert.timing(ok, ex.metrics(rows))
        st.markdown('**Anticipation mesurée (horloge de la trace)**')
        st.dataframe(pd.DataFrame([{
            'Trace': k, 'Préalerte − T0 (s)': v['after_T0_s'], 'Fenêtre chevauchant T0': 'oui' if v['window_overlaps_T0'] else 'non',
            'Avant règle SIEM (s)': v['before_rule_s'], 'Avant phase critique T3 (s)': v['before_critical_s'],
            'Calcul (ms)': round(v['processing_ms'] or 0, 1)} for k, v in lead.items()]), hide_index=True, use_container_width=True)
        st.caption('Ces écarts sont mesurés sur les horodatages de la trace AIT. Ils ne sont pas des délais de traitement mesurés '
                   'et ne constituent pas une validation indépendante (Wheeler et Wilson ont déjà servi de test). '
                   'La détection survient après le début de la reconnaissance : c’est une préalerte avant la phase critique, pas une prédiction avant toute activité malveillante.')
        st.info('Préparation PCA/PRA anticipée possible : vérifier les contacts de crise, la capacité du service de secours et '
                'l’âge de la dernière sauvegarde par rapport au RPO. Aucune activation sans qualification SOC et approbation humaine.')
    provenance(state)
    with st.expander('Qualité des observations expérimentales V8.1'):
        st.write(f"Fenêtres de 30 s alignées : {sum(r['observation']['end'] - r['observation']['start'] == 30 for r in rows)}/{len(rows)}")
        st.write(f"Écarts entre fenêtres consécutives (s) : {sorted({b['historical'] - a['historical'] for a, b in zip(rows, rows[1:]) if a['scenario'] == b['scenario']}) or '—'}")
        st.caption('Les fenêtres manquantes ne sont jamais remplacées par des zéros ; le maintien est réinitialisé à la première fenêtre manquante.')


def ddos_block():
    st.markdown('#### Random Forest E0 · canal expérimental')
    folder, state = latest('DDoS')
    if not folder:
        st.caption('Aucun exercice DDoS. Démarrer une simulation DDoS ci-dessous.')
        return
    rows = ex.events(folder)[:state.get('completed', 0)]
    contract = state.get('contract') or {}
    found = list(prealert.detect(rows, contract)) if rows else []
    ok = [a for a in found if a['admissible']]
    ddos = sum(r['decisions']['RF E0'] for r in rows)
    last = rows[-1] if rows else None
    phase = {'A': 'A · normal', 'B': 'B · DDoS', 'D': 'D · retour'}.get((last or {}).get('phase'), '—')
    cards([('État · exercice DDoS', 'Alerte DDoS expérimentale' if ok else ('Analyse' if rows else state.get('status'))),
           ('Flux scorés · exercice', len(rows)), ('Lot courant', phase)], [1.6, 1, 1])
    cards([('Classés BENIGN', len(rows) - ddos), ('Classés DDoS', ddos), ('Alertes admissibles', len(ok))])
    cards([('Dernier score DDoS', f"{last['scores']['RF E0']:.4f}" if last else None),
           ('Flux éligibles hors entraînement', contract.get('eligible')),
           ('Inférence RF', f"{last['main_ms']:.1f} ms" if last else None)])
    for a in ok:
        st.warning(f"**Alerte DDoS expérimentale** · Score RF E0 : {a['score']:.4f} · minute {a['flow_minute']} (horloge de la trace, fuseau inconnu)\n\n"
                   f"{a['message']} Classification binaire : elle n'identifie pas avec certitude le type d'attaque hors du contrat d'entraînement CICIDS2017.")
        st.caption('Corroboration (non requise) : ' + ', '.join(f"{k} {'oui' if v else 'non'}" for k, v in a['corroboration'].items()))
    if rows:
        frame = pd.DataFrame([dict(ordre=r['seq'], phase=r.get('phase', '—'), score=r['scores']['RF E0'],
                                   classe='DDoS' if r['decisions']['RF E0'] else 'BENIGN') for r in rows])
        fig = go.Figure()
        for i, label in enumerate(('BENIGN', 'DDoS')):
            part = frame[frame.classe == label]
            fig.add_scatter(x=part.ordre, y=part.score, mode='markers', name='Classe ' + label, marker=dict(color=COLORS[i], size=8))
        fig.update_layout(xaxis_title='Flux traités (ordre chronologique)', yaxis_title='Score DDoS RF E0')
        fig.update_yaxes(range=[-.03, 1.05])
        show(fig, 'surv_ex_rf_' + folder.name, 280)
        phases = []
        for p in ('A', 'B', 'D'):
            part = [r for r in rows if r.get('phase') == p]
            if part:
                pred = [r['decisions']['RF E0'] for r in part]
                truth = [r['truth'] == 'DDoS' for r in part]
                phases.append({'Phase': p, 'Flux': len(part), 'BENIGN (modèle)': pred.count(False), 'DDoS (modèle)': pred.count(True),
                               'Erreurs vs annotation': sum(x != y for x, y in zip(pred, truth))})
        if phases:
            st.dataframe(pd.DataFrame(phases), hide_index=True, use_container_width=True)
            st.caption('A flux normaux · B début du DDoS annoté · D retour à la normale. Les annotations ne servent qu’à l’évaluation, jamais en entrée.')
        with st.expander('Historique des classifications expérimentales'):
            st.dataframe(pd.DataFrame([{'N°': r['seq'], 'Minute (trace)': r['historical'], 'Phase': r.get('phase'),
                                        'Classe RF E0': 'DDoS' if r['decisions']['RF E0'] else 'BENIGN',
                                        'Score': round(r['scores']['RF E0'], 6), 'Annotation': r['truth']} for r in rows][::-1]),
                         hide_index=True, use_container_width=True)
    provenance(state)
    st.caption('Qualité : 78 caractéristiques CICIDS2017 vérifiées par nom et ordre, valeurs finies, lignes identiques à train.csv exclues. '
               'Même capture que l’entraînement E0 : démonstration fonctionnelle, pas validation indépendante.')


def controls():
    st.markdown('#### Contrôle des exercices')
    active = next((p.parent for p in ex.history() if ex.read(p).get('status') not in ex.DONE), None)
    if active is None:
        a, b, c = st.columns([1, 1, 2])
        pace = c.select_slider('Pause entre deux observations (s)', [.25, .5, 1., 2., 5.], value=1., key='surv_pace')
        for col, kind, label in ((a, 'WEB', 'Démarrer la simulation WEB'), (b, 'DDoS', 'Démarrer la simulation DDoS')):
            if col.button(label, key='surv_start_' + kind, type='primary'):
                try:
                    ex.launch(kind, pace)
                except (RuntimeError, OSError, ValueError) as exc:
                    st.error(str(exc))
                else:
                    st.rerun()
    else:
        state = ex.read(active / 'state.json')
        st.caption(f"Exercice actif {state['kind']} · {state['status']} · {state.get('completed', 0)}/{(state.get('contract') or {}).get('total', '…')}")
        a, b, c = st.columns(3)
        for col, label, cmd in ((a, 'Mettre en pause', 'pause'), (b, 'Reprendre', 'run'), (c, 'Arrêter', 'stop')):
            if col.button(label, key='surv_' + cmd, disabled=(cmd == 'run' and state['status'] != 'Pause')):
                ex.control(active, cmd)
    runs = [p.parent for p in ex.history()][:10]
    if runs:
        from app import exercises
        choice = st.selectbox('Preuves et qualification SOC', runs, key='surv_run',
                              format_func=lambda f: f"{ex.read(f / 'state.json')['kind']} · {ex.read(f / 'state.json')['started'][:19]} UTC · {f.name[:8]}")
        state = ex.read(choice / 'state.json')
        rows = ex.events(choice)[:state.get('completed', 0)]
        st.download_button('Exporter les preuves de l’exercice', exercises.export(choice), file_name='RESILIX-' + choice.name + '.zip',
                           mime='application/zip', key='surv_export')
        if state['status'] not in ('Erreur', 'Arrêté') and rows:
            with st.expander('Qualification SOC, GRC/BIA, OPA, SOAR et PCA/PRA', expanded=False):
                exercises.soc(choice, rows)


def render():
    st.divider()
    st.subheader('Canal expérimental isolé')
    st.caption(EXPERIMENTAL + '. Ces résultats ne sont jamais ajoutés aux compteurs bancaires ci-dessus, '
               'ni aux preuves bancaires. Aucun paquet de trace n’est envoyé vers la banque.')
    if hasattr(st, 'fragment') and st.session_state.get('surv_auto', True):
        st.fragment(run_every='3s')(live)()
    else:
        live()
    controls()


def live():
    web_block()
    ddos_block()
