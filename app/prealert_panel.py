"""Read-only hypothetical risk evaluation; never creates alerts or incidents."""
import json, sqlite3, re
from grc.bia_risk_link import RISK_PATH, RISK_FIELDS, load_records

class UnknownThreat(ValueError):
    pass

def validate_threat(value):
    rows = load_records(RISK_PATH, RISK_FIELDS)
    if not any(row["service_id"] == "SVC-PORTAL-DEMO" and row["attack_type"] == value for row in rows):
        raise UnknownThreat("Type absent du registre du portail. Sélectionnez le type exact et enregistrez la qualification.")
from datetime import datetime, timezone
from app import bank_review

ROUTES={'GRC / BIA et OPA':'/api/v1/risks/evaluate','Priorité métier OPA':'/api/v1/risks/prioritize'}
def evaluate(api,k,entry,mode,severity,path=bank_review.PATH,*,record_result=True):
    if not re.fullmatch('[a-f0-9]{64}',k) or entry['review']['candidate']['trigger_input_sha256']!=k:
        raise ValueError('Dossier incohérent')
    if entry['decision']!='En investigation' or severity not in ('low','medium','high','critical'):
        raise ValueError('Investigation enregistrée et gravité hypothétique requises')
    qualified=entry.get('qualification')
    attack_type=qualified['qualification']['attack_type'] if qualified else 'WEB Reconnaissance'
    payload=dict(incident_id='PREVIEW-'+k,service_id='SVC-PORTAL-DEMO',attack_type=attack_type,severity=severity,simulation=True)
    if qualified:
        validate_threat(attack_type)
    result=api.post(ROUTES[mode],payload)
    ctx=result['context']; dec=result['opa_decision']
    if any(ctx.get(x)!=payload[x] or dec.get(x)!=payload[x] for x in ('service_id','attack_type')) or dec.get('incident_id')!=payload['incident_id'] or dec.get('source_severity')!=severity or dec.get('risk_id')!=ctx.get('risk_id') or dec.get('execution_allowed') is not False or dec.get('simulation') is not True or dec.get('human_approval_required') is not True:
        raise ValueError('Réponse OPA incohérente')
    if mode=='Priorité métier OPA':
        p=result['business_priority']
        if p.get('incident_id')!=payload['incident_id'] or p.get('execution_allowed') is not False or p.get('human_approval_required') is not True or p.get('simulation') is not True: raise ValueError('Priorité incohérente')
    record=dict(scope='HYPOTHETICAL_PREALERT_ONLY',timestamp=datetime.now(timezone.utc).isoformat(),mode=mode,input=payload,result=result)
    if qualified:
        record.update(scope='QUALIFIED_PREALERT_PREVIEW_ONLY',qualification_request_id=qualified['request_id'])
    if not record_result:
        return record
    with bank_review.store(path) as db:
        db.execute('CREATE TABLE IF NOT EXISTS preliminary_evaluations (review_id TEXT NOT NULL, record TEXT NOT NULL)')
        db.execute('INSERT INTO preliminary_evaluations VALUES (?,?)',(k,json.dumps(record,ensure_ascii=False,allow_nan=False)))
    return record

def history(k,path=bank_review.PATH):
    with bank_review.store(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='preliminary_evaluations'").fetchone(): return []
        return [json.loads(r[0]) for r in db.execute('SELECT record FROM preliminary_evaluations WHERE review_id=? ORDER BY rowid DESC LIMIT 100',(k,))]

def render(st,api_factory,k,entry):
    st.subheader('Évaluation préliminaire GRC / BIA / OPA')
    st.warning('Hypothèse de travail : WEB Reconnaissance sur le portail fictif. Ni attaque confirmée, ni incident, ni escalade. Le score IA ne fixe pas la gravité.')
    c=entry['review']['candidate']; st.write('Fenêtre UTC :',c['trigger_window_utc']); st.write('Score IA :',c['trigger_score'])
    with st.expander('Preuves enregistrées et contexte de couverture'):
        st.json({'review':entry['review'],'audit':entry.get('audit',{})})
    severity=st.selectbox('Gravité hypothétique (à justifier dans la revue)',[None,'low','medium','high','critical'],key='pre_severity_'+k)
    if entry['decision']!='En investigation': st.info('Enregistrer la décision En investigation avant évaluation.')
    for mode in ROUTES:
        if st.button('Évaluer '+mode,key='pre_'+mode+k,disabled=severity is None or entry['decision']!='En investigation'):
            try: evaluate(api_factory(),k,entry,mode,severity); st.success('Évaluation préliminaire enregistrée.')
            except Exception as exc: st.error('Évaluation non confirmée : '+type(exc).__name__+'. Vérifier le backend GRC/OPA.')
    try: records=history(k)
    except (OSError,sqlite3.Error,ValueError): st.error('Historique indisponible'); return
    for i,r in enumerate(records):
        with st.expander(r['timestamp']+' · '+r['mode'],expanded=i==0):
            result=r['result']; ctx=result['context']; dec=result['opa_decision']
            st.write('Risque :',ctx.get('risk_id'),'Score :',ctx.get('risk_score'))
            st.write('RTO (min) :',ctx.get('rto_minutes'),'RPO (min) :',ctx.get('rpo_minutes'))
            st.write('Recommandation hypothétique :',dec.get('recommended_action'))
            st.json(r)
    if records: st.download_button('Exporter les évaluations préliminaires',json.dumps(records,ensure_ascii=False,indent=2),file_name='preliminary_'+k[:12]+'.json',key='pre_export_'+k)

    # --- Confirmation and SOC qualification section ---
    st.subheader('Qualification SOC de la préalerte')
    if entry['decision'] != 'En investigation':
        st.info('La décision doit être « En investigation » avec au moins une évaluation préliminaire avant qualification.')
        return
    if not records:
        st.info('Effectuer au moins une évaluation préliminaire GRC/BIA/OPA avant de qualifier.')
        return

    st.warning('⚠️ La qualification crée une alerte SOC à partir de cette préalerte bancaire vivante. '
               'Cette action est irréversible et nécessite une justification détaillée.')

    qualification=(bank_review.read_case(k) or {}).get('qualification') or {}
    if qualification.get('qualification',{}).get('attack_type')!='WEB Reconnaissance':
        st.info('Le bridge actuel exige une qualification humaine WEB Reconnaissance enregistrée dans Studio.')
        return

    qual_severity = st.selectbox(
        'Gravité pour l\'alerte SOC qualifiée',
        [None, 'low', 'medium', 'high', 'critical'],
        key='qual_severity_' + k
    )
    qual_justification = st.text_area(
        'Justification de la qualification (obligatoire)',
        key='qual_justif_' + k,
        max_chars=4000
    )

    if st.button('Qualifier → Créer l\'alerte SOC', key='qual_btn_' + k,
                 disabled=qual_severity is None or not (qual_justification or '').strip()):
        try:
            api = api_factory()
            result = api.post('/api/v1/prealerts/qualify', dict(
                review_key=k,
                severity=qual_severity,
                service_id='SVC-PORTAL-DEMO',
                justification=qual_justification.strip(),
                simulation=True,
            ))
            st.success(f'Alerte SOC qualifiée : {result["alert_id"]}')
            st.json(result)
            # Update bank_review decision
            try:
                alerts = api.get('/api/v1/alerts')
                bank_review.save(k, 'Alerte SOC associée', qual_justification.strip(), result['alert_id'], alerts)
            except Exception:
                pass  # Non-blocking: the SOC alert is already created
        except Exception as exc:
            st.error(f'Qualification échouée : {type(exc).__name__}. Vérifier le backend.')
