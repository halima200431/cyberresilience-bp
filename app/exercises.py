"""Guided, isolated historical exercises in the SOC palette."""
import io
import json
import subprocess
import zipfile
from datetime import datetime,timezone
import pandas as pd
import plotly.express as px
import streamlit as st
from app.components.charts import COLORS,show
from simulation import exercise as ex
from simulation.transport import query,verify
from simulation.review import candidates,decide


def date(t):
    if t is None:
        return '—'
    if isinstance(t,str):
        return t.replace('T',' ')
    return datetime.fromtimestamp(t,timezone.utc).strftime('%d/%m/%Y %H:%M:%S')


def export(folder):
    data=io.BytesIO()
    with zipfile.ZipFile(data,'w',zipfile.ZIP_DEFLATED) as archive:
        for path in folder.glob('*.json'):
            if path.name!='control.json':
                archive.writestr(path.name,path.read_bytes())
        archive.writestr('recherche.spl',query(folder.name))
    return data.getvalue()


def soc(folder,rows):
    eligible={}
    for r in candidates(rows,ex.read(folder/'state.json').get('contract')):
        eligible.setdefault(r['scenario'],r)
    st.subheader('Qualification SOC et continuité')
    if not eligible:
        st.caption('Aucune préalerte ou alerte admissible pour le moment. Aucune alerte créée.')
    for name,row in eligible.items():
        uid=folder.name
        key=uid+name
        report=ex.read(folder/f'review-{name}.json')
        st.markdown(f"**{name.title()}** · observation {row['seq']} · {date(row['historical'])}")
        if not report:
            web=row['kind']=='WEB'
            st.caption('Préalerte V8.1 admissible : franchissement strict du seuil gelé, maintien 120 s. Comparateurs et règle SIEM consignés comme corroboration, non requis.' if web else 'Classe DDoS RF E0 admissible. Comparateurs consignés comme corroboration. La classe seule ne démontre aucun impact critique.')
            with st.form('review'+key):
                severity=st.selectbox('Gravité retenue',['medium','high'] if web else ['medium','high','critical'])
                reason=st.text_area('Justification SOC et impact documenté, sans données sensibles')
                confirm=st.checkbox('Je confirme la qualification de ce signal dans cet exercice uniquement.')
                crisis=False if web else st.checkbox('Impact critique documenté et demande explicite de revue de crise simulée via le circuit dédié')
                if st.form_submit_button('Qualifier et consulter GRC / OPA'):
                    if not confirm or not reason.strip() or (severity=='critical')!=crisis or (crisis and len(reason.strip())<24):
                        st.warning('Confirmer et motiver la qualification. La gravité critique nécessite un impact documenté et une demande de revue.')
                    else:
                        body=dict(uid=uid,scenario=name,severity=severity,reason=reason,confirm=confirm,dispatch=crisis)
                        with st.spinner('Vérification du contrat et consultation OPA'):
                            result=subprocess.run([str(ex.PY),'-m','simulation.review'],input=json.dumps(body).encode(),
                                cwd=ex.ROOT,capture_output=True,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                        if result.returncode:
                            st.error('Traitement incomplet. Vérifier les preuves et la disponibilité OPA.')
                        else:
                            st.rerun()
            continue
        st.write('Alerte simulée',report['alert']['alert_id'],report['alert']['severity'])
        st.caption(' · '.join(f"{k} {report.get(k) or '—'}" for k in ('T4','T5','T6','T7')))
        if not report.get('evaluation'):
            st.warning('Qualification enregistrée. Évaluation non confirmée, aucune transmission autorisée.')
            continue
        ev=report['evaluation']
        ctx=ev['context']
        st.write(f"Risque {ctx['risk_id']} · score {ev['assessment']['risk_score']} · RTO {ctx['rto_minutes']} min · RPO {ctx['rpo_minutes']} min")
        st.write('OPA',ev['opa_decision']['recommended_action'],' · SOAR',report['soar'])
        st.caption('PCA · vérifier la capacité du service de secours et les contacts. PRA · contrôler la dernière sauvegarde et comparer son âge au RPO. Aucune activation.')
        with st.expander('Rapport de gestion de crise · '+name):
            st.json(report)
        if report.get('T6') and not report.get('T7'):
            with st.form('approval'+key,clear_on_submit=True):
                user=st.text_input('Compte individuel de revue')
                password=st.text_input('Mot de passe de revue',type='password')
                choice=st.radio('Décision',['rejected','approved'])
                why=st.text_input('Motif de la décision')
                if st.form_submit_button('Enregistrer la décision simulée'):
                    try:
                        decide(uid,name,user,password,choice,why)
                    except Exception:
                        st.error('Décision non enregistrée. Vérifier le compte et le délai de revue.')
                    else:
                        st.rerun()


def panel(folder):
    uid=folder.name
    state=ex.read(folder/'state.json')
    rows=ex.events(folder)[:state['completed']]
    finished=state['status'] in ex.DONE
    web=state['kind']=='WEB'
    total=state.get('contract',{}).get('total')
    st.caption(f"{uid} · début UTC {state['started']}")
    st.progress(len(rows)/total if total else 0.,text=f"{state['status']} · {state.get('scenario','')} · {state.get('phase','')} · {len(rows)} / {total or '…'}")
    if state.get('error'):
        st.error(state['error'])
    if not finished:
        a,b,c=st.columns(3)
        for col,label,cmd in [(a,'Pause','pause'),(b,'Reprendre','run'),(c,'Arrêter','stop')]:
            if col.button(label,key=uid+cmd,disabled=(cmd=='run' and state['status']!='Pause')):
                ex.control(folder,cmd)
        st.caption('Les commandes s’appliquent entre deux observations. Le chargement initial peut prendre une minute.')
    bank=state.get('bank',{})
    st.caption(f"Banque réelle · HTTP {bank.get('http','—')} · HEAD concordant dans la collecte {'oui' if bank.get('observed') else 'non confirmé'} · classes du même lot RF {', '.join(s['label'] for s in bank.get('rf_same_batch',[])) or '—'}. Corrélation temporelle uniquement.")
    if rows:
        latest=rows[-1]
        primary='V8.1' if web else 'RF E0'
        rule='SIEM' if web else 'P99'
        a,b,c,d=st.columns(4)
        a.metric(primary,f"{latest['scores'][primary]:.6f}")
        b.metric('Décision',('Priorité' if latest['decisions'][primary] else 'Veille') if web else ('DDoS' if latest['decisions'][primary] else 'BENIGN'))
        c.metric(rule,'Signal' if latest['decisions'][rule] else 'Aucun')
        d.metric('Inférence principale',f"{latest['main_ms']:.1f} ms")
        st.caption(f"Trace {date(latest['historical'])} · position relative {latest['logical_s']:+d} s · calcul terminé {latest['available_utc']} · traitement total {latest['processing_ms']:.1f} ms")
        if web and any(r['decisions'][primary] for r in rows if r['scenario']==latest['scenario']):
            st.info('Priorité observée. Préparer les contacts PCA et vérifier la disponibilité des sauvegardes PRA. Attendre la qualification SOC avant toute escalade.')
        frame=pd.DataFrame([dict(ordre=r['seq'],trace=r['scenario'],**r['scores']) for r in rows])
        fig=px.line(frame,x='ordre',y=list(latest['scores']),line_group='trace',markers=True,
                    color_discrete_sequence=COLORS,labels={'value':'Score brut','ordre':'Observation','variable':'Modèle'})
        fig.update_yaxes(range=[-.03,1.05])
        if web:
            fig.add_hline(y=state['contract']['threshold'],line_dash='dot',annotation_text='Seuil V8.1')
        show(fig,'exercise_'+uid,320)
        m=ex.metrics(rows)
        st.subheader('Chronologie comparative')
        st.caption('T0 début annoté · T1 IA · T2 règle reproduite · T3 phase critique. T4 qualification · T5 OPA · T6 accusé SOAR · T7 décision humaine, en UTC réel.')
        st.caption('AIT en UTC. Les fenêtres frontières restent visibles et sont exclues des délais.' if web else 'Friday à la minute, fuseau inconnu. Ordre du fichier à minute égale. T1 et T2 retiennent les signaux sur les flux annotés DDoS. Aucun délai en secondes ni phase critique déduits.')
        for name,t in m['episodes'].items():
            st.markdown('**'+name.title()+'**')
            st.write(' · '.join(f"{k} {date(t[k])}" for k in ('T0','T1','T2','T3')))
            if t['first']:
                st.dataframe(pd.DataFrame([{'Méthode':k,'Première décision historique':date(v),'Disponible au rejeu UTC':t['available_utc'][k]} for k,v in t['first'].items()]),hide_index=True)
            if not web:
                counts=[]
                for method in latest['decisions']:
                    hits=[(r['decisions'][method],r['truth']=='DDoS') for r in rows]
                    counts.append({'Méthode':method,'VP':hits.count((True,True)),'FP':hits.count((True,False)),
                                   'VN':hits.count((False,False)),'FN':hits.count((False,True))})
                st.dataframe(pd.DataFrame(counts),hide_index=True)
                if not t['T2'] and t['T0']:
                    st.caption('Aucun flux DDoS correctement signalé par P99 à ce stade.')
            if web:
                st.write(' · '.join(f"{title} {t.get(k,'—')} s" for k,title in [('ai_s','Délai IA'),('rule_s','Délai règle'),('gain_s','Gain'),('lead_s','Marge PCA/PRA')]))
                if t['T3'] and not t['T1']:
                    st.warning('Aucune anticipation sur les fenêtres admissibles avant la phase critique.')
        if m['pairs']:
            st.success(f"MTTD sur {m['pairs']} paire(s) · IA {m['MTTD_ai_s']:.1f} s · règle {m['MTTD_rule_s']:.1f} s · réduction {m['reduction_pct']:.1f} %")
        with st.expander('Observations, scores et décisions'):
            st.dataframe(pd.DataFrame([{'N°':r['seq'],'Trace':r['scenario'],'Heure':date(r['historical']),**r['scores'],
                'Signaux':', '.join(k for k,v in r['decisions'].items() if v),'Annotation':r.get('truth'),'ms':r['processing_ms']} for r in rows][::-1]),hide_index=True)
            st.json(latest['observation'])
        if state['status'] not in ('Erreur','Arrêté'):
            soc(folder,rows)
    st.subheader('Splunk et preuves')
    receipt=ex.read(folder/'delivery.json',{})
    index=ex.read(folder/'indexed.json',{})
    ok=bool(rows and index.get('verified') and index.get('expected')==len(rows))
    st.caption(f"HEC accepté {receipt.get('accepted',0)} · indexation {'vérifiée' if ok else 'non confirmée'} · {receipt.get('blocked','')}")
    st.code(query(uid)+' | sort 0 seq | table _time scenario seq historical scores.* decisions.* event_id',language=None)
    if finished and rows:
        with st.expander('Contrôler les événements indexés'):
            with st.form('verify'+uid,clear_on_submit=True):
                account=st.text_input('Compte de lecture Splunk local')
                secret=st.text_input('Mot de passe Splunk local',type='password')
                if st.form_submit_button('Comparer les événements indexés aux preuves'):
                    try:
                        result=verify(uid,account,secret)
                        st.write(result)
                    except Exception:
                        st.error('Indexation non confirmée. Vérifier le compte local et Splunk REST.')
        st.download_button('Exporter les preuves',export(folder),file_name='RESILIX-'+uid+'.zip',mime='application/zip')


def render():
    st.caption('EXERCICE ISOLÉ · Traces historiques déjà étudiées · Aucune action opérationnelle · Aucun paquet de la trace transmis à la banque')
    existing=ex.history()
    labels={p.parent.name:f"{s['kind']} · {s['started'][:19]} UTC · {p.parent.name[:8]}" for p in existing for s in [ex.read(p)]}
    if 'exercise_next' in st.session_state:
        st.session_state.exercise_id=st.session_state.pop('exercise_next')
    selected=st.selectbox('Consulter les résultats',list(labels)+[''],
                          format_func=lambda k:labels.get(k,'Nouvel exercice'),key='exercise_id')
    if selected and st.button('Préparer un nouvel exercice'):
        st.session_state.exercise_next=''
        st.rerun()
    if not selected:
        kind=st.radio('Scénario',['WEB','DDoS'],format_func=lambda x:'Simulation WEB proactive' if x=='WEB' else 'Simulation DDoS réactive')
        pace=st.select_slider('Pause entre deux observations (secondes)',[.25,.5,1.,2.,5.],value=1.)
        st.caption('Les fenêtres WEB conservent leur durée historique de 30 s. Les flux DDoS sont échantillonnés par minute. La cadence de présentation ne mesure pas le délai de détection.')
        if st.button('Démarrer la simulation',type='primary'):
            try:
                st.session_state.exercise_next=ex.launch(kind,pace)
            except (RuntimeError,OSError) as exc:
                st.error(str(exc))
            else:
                st.rerun()
    else:
        folder=ex.directory(selected)
        if ex.read(folder/'state.json')['status'] in ex.DONE:
            panel(folder)
        else:
            st.fragment(run_every='2s')(panel)(folder)
