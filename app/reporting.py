"""Read-only evidence aggregation for RESILIX. Never evaluates or dispatches."""
from datetime import datetime, timezone
from urllib.parse import quote
import math
import re

# Explicit export fields only; no request headers, raw features, credentials or raw payloads.
FIELDS = {
 'alert': 'alert_id event_id detector model_version predicted_label attack_score severity service_id attack_type attack_type_source timestamp simulation score_id',
 'detection': 'detection_id event_id detector model_version predicted_label attack_score confidence timestamp simulation service_id',
 'score': 'score_id event_id run_id scenario version model_version score threshold priority qualification_status window_end decision_timestamp replay test_only simulation service_id',
 'incident': 'incident_id alert_id event_id severity service_id attack_type timestamp created_at simulation risk_id',
 'context': 'risk_id risk_name service_id service_name asset_id attack_type risk_score risk_level business_criticality rto_minutes rpo_minutes workaround recovery_objectives_hypothetical human_approval_required simulation',
 'assessment': 'probability impact risk_score risk_level assessment_basis probability_rationale impact_rationale security_controls risk_owner treatment_strategy status',
 'opa': 'incident_id event_id alert_id classification escalation_required execution_allowed reason action decision policy_id policy_version timestamp simulation human_approval_required',
 'status': 'incident_id event_id dispatch_status workflow_status created_at dispatch_started_at dispatch_completed_at approval_expires_at error_code execution_allowed simulation',
 'decision': 'incident_id decision reason timestamp simulation execution_allowed',
}
LABELS = {'event_id':'Événement','alert_id':'Alerte','incident_id':'Incident','score_id':'Score ID','attack_type':'Type de menace','attack_type_source':'Source de qualification','severity':'Gravité SOC','service_id':'Service ID','service_name':'Service métier','timestamp':'Horodatage source','created_at':'Création','dispatch_started_at':'Début de livraison','dispatch_completed_at':'Fin de livraison','approval_expires_at':'Échéance de revue','predicted_label':'Prédiction','attack_score':'Score de détection','model_version':'Version du modèle','risk_score':'Score de risque','risk_level':'Niveau de risque','risk_id':'Risque ID','rto_minutes':'RTO (min)','rpo_minutes':'RPO (min)','execution_allowed':'Exécution autorisée','decision':'Décision','reason':'Justification','dispatch_status':'État de livraison','workflow_status':'État du workflow','simulation':'Simulation','test_only':'Test uniquement','replay':'Rejeu','ingested_at':'Ingestion backend','assessment_basis':'Base de l’évaluation','probability':'Probabilité','impact':'Impact','workaround':'Solution de contournement'}
SECRET = re.compile(r'(?i)(bearer\s+[^\s,;]+|(?:password|passwd|mot de passe|api[_ -]?key|token|secret|authorization)\s*[:=]\s*[^\s,;]+)')

def clean(value):
    if value is None or isinstance(value,(bool,int)): return value
    if isinstance(value,float): return value if math.isfinite(value) else None
    if isinstance(value,str):
        value=SECRET.sub('[masqué]',value)
        value=' '.join(value.split())
        return value[:6000]+(' … [tronqué]' if len(value)>6000 else '')
    return None

def fields(kind, obj):
    if not isinstance(obj,dict): return {}
    return {k:clean(obj[k]) for k in FIELDS[kind].split() if k in obj and (obj[k] is None or isinstance(obj[k],(str,bool,int,float)))}

def display(v):
    if v is None:return 'Non renseigné'
    if v is True:return 'Oui'
    if v is False:return 'Non'
    return str(v)

def label(k):return LABELS.get(k,k.replace('_',' ').capitalize())

def utcnow():return datetime.now(timezone.utc).isoformat(timespec='seconds')

def ident(x,key):
    return x.get(key) if isinstance(x,dict) and isinstance(x.get(key),str) and x.get(key) else None

def same(x,key,v):return v is not None and ident(x,key)==v

def collect(api, *, kind, selected, alerts, incident_page, evaluations, error_types=(RuntimeError,ValueError), offset=0):
    """Build a bounded dossier using GET only. Missing data is never a negative proof."""
    if kind not in ('alert','incident'):raise ValueError('Type de dossier invalide')
    notes=[]; sources=[]; sections=[]; steps=[]; dates=[]
    def read(path, typ, **params):
        try:
            obj=api.get(path,**params)
            if not isinstance(obj,typ):raise ValueError('Format inattendu')
            sources.append({'source':path,'état':'Lecture confirmée'})
            return obj
        except error_types + (TypeError, KeyError):
            sources.append({'source':path,'état':'Lecture non confirmée'})
            notes.append('Lecture non confirmée : '+path)
            return None
    def add(title, data, source):
        if data: sections.append({'title':title,'data':data,'source':source})
    def step(name,state,detail):steps.append({'étape':name,'état':state,'preuve':detail})
    def date(name,value,source):
        if isinstance(value,str) and value: dates.append({'étape':name,'date':clean(value),'source':source})
    aid=ident(selected,'alert_id'); eid=ident(selected,'event_id'); iid=ident(selected,'incident_id')
    if not aid or not eid or (kind=='incident' and not iid):raise ValueError('Identifiants de corrélation absents')
    alert=selected if kind=='alert' else next((a for a in alerts if same(a,'alert_id',aid) and same(a,'event_id',eid)),None)
    fresh=read('/api/v1/alerts/'+quote(aid,safe=''),dict)
    if same(fresh,'alert_id',aid) and same(fresh,'event_id',eid): alert=fresh
    elif fresh is not None: notes.append('Alerte détaillée ignorée : identifiants incompatibles.')
    if alert: add('Alerte et qualification SOC',fields('alert',alert),'Alerte API corrélée par alert_id et event_id');date('Horodatage de l’alerte',alert.get('timestamp'),'Alerte API')
    else: notes.append('Alerte source non retrouvée avec les deux identifiants.')
    detector=(alert or {}).get('detector'); version=(alert or {}).get('model_version')
    detected=False
    if version=='8.1' or detector=='gradient_boosting':
        records=read('/api/v1/surveillance',list,limit=1000,offset=0)
        for row in records or []:
            if not isinstance(row,dict):continue
            score=row.get('score')
            if same(score,'event_id',eid) and (not (alert or {}).get('score_id') or same(score,'score_id',alert['score_id'])):
                add('Surveillance V8.1',dict(fields('score',score),ingested_at=clean(row.get('ingested_at'))),'Fenêtre V8.1 stockée ; event_id exact')
                date('Fin de fenêtre',score.get('window_end'),'V8.1');date('Décision V8.1',score.get('decision_timestamp'),'V8.1');date('Ingestion',row.get('ingested_at'),'V8.1');detected=True
        if records is not None and len(records)>=1000:notes.append('Recherche V8.1 limitée aux 1 000 premières fenêtres.')
    else:
        records=read('/api/v1/dashboard/detections',list,limit=1000,offset=0)
        for row in records or []:
            if not isinstance(row,dict):continue
            nested=row.get('alert')
            if same(row,'event_id',eid) and (not isinstance(nested,dict) or same(nested,'alert_id',aid)):
                add('Détection Random Forest',fields('detection',row),'Résultat RF stocké ; event_id exact');date('Détection',row.get('timestamp'),'RF');detected=True
        if records is not None and len(records)>=1000:notes.append('Recherche RF limitée aux 1 000 premiers résultats.')
    step('Détection','Observée' if detected else 'Non établie','Résultat corrélé retrouvé' if detected else 'Aucun résultat corrélé dans le périmètre consulté')
    step('Qualification SOC','Observée' if alert else 'Non établie','Alerte source disponible' if alert else 'Alerte source non confirmée')
    matched=[selected] if kind=='incident' else [x for x in (incident_page or []) if same(x,'alert_id',aid) and same(x,'event_id',eid) and ident(x,'incident_id')]
    if kind=='alert':notes.append(f'Recherche des incidents : page de 1 000 maximum, offset {offset}. Une absence dans cette page ne prouve pas une absence globale.')
    if not matched:
        sessions=[v for v in (evaluations or {}).values() if isinstance(v,dict) and same(v.get('source_alert'),'alert_id',aid) and same(v.get('source_alert'),'event_id',eid)]
        if sessions:
            for ev in sessions:
                for k,title in [('context','GRC / BIA'),('assessment','Évaluation du risque'),('opa_decision','Décision OPA')]:add(title+' (session)',fields('opa' if k=='opa_decision' else k,ev.get(k)),'Réponse de session non persistée ; source_alert corrélée')
            step('GRC / BIA / OPA','Session','Évaluation de session disponible ; persistance non établie')
        else:step('GRC / BIA / OPA','Non établie','Aucun snapshot lié dans le périmètre consulté')
        step('SOAR / revue humaine','Non établie','Aucun incident corrélé dans la page consultée')
    if len(matched)>20:notes.append('Détails limités aux 20 premiers incidents corrélés ; consulter les autres par incident.')
    for item in matched[:20]:
        current=ident(item,'incident_id'); path=quote(current,safe='')
        add('Incident '+current,fields('incident',item),'Projection des incidents persistés')
        snap=read('/api/v1/dashboard/incidents/'+path+'/evaluation',dict)
        state=read('/api/v1/incidents/'+path+'/status',dict)
        if state is not None and not (same(state,'incident_id',current) and same(state,'event_id',eid)):
            notes.append('Statut ignoré : corrélation incompatible pour '+current);state=None;snap=None
        ctx=(snap or {}).get('context'); assessment=(snap or {}).get('assessment'); opa=(snap or {}).get('opa_decision')
        if isinstance(opa,dict) and any(k in opa and opa[k]!=v for k,v in [('incident_id',current),('event_id',eid),('alert_id',aid)]):
            notes.append('Snapshot ignoré : identifiants OPA incompatibles.');ctx=assessment=opa=None
        for k,title,obj in [('context','GRC / BIA',ctx),('assessment','Évaluation du risque',assessment),('opa','Décision OPA',opa)]:add(title+' · '+current,fields(k,obj),'Snapshot à la création de l’incident')
        step('GRC / BIA · '+current,'Observée' if ctx and assessment else 'Non établie','Snapshot du risque et du contexte' if ctx and assessment else 'Snapshot incomplet ou absent')
        step('OPA · '+current,'Observée' if opa else 'Non établie','Décision persistée' if opa else 'Décision non confirmée')
        add('SOAR · '+current,fields('status',state),'Statut backend de l’incident')
        decision=(state or {}).get('decision'); decision=decision if same(decision,'incident_id',current) else None
        add('Revue humaine · '+current,fields('decision',decision),'Décision individuelle persistée ; identifiant du décideur omis')
        step('SOAR · '+current,display((state or {}).get('dispatch_status')),'Workflow : '+display((state or {}).get('workflow_status'))+' ; ACK distinct de l’approbation')
        step('Revue humaine · '+current,display(decision.get('decision')) if decision else 'Non établie','Décision individuelle persistée' if decision else 'Aucune décision corrélée disponible')
        for k,title in [('created_at','Création de l’incident'),('dispatch_started_at','Début de livraison'),('dispatch_completed_at','Fin de livraison'),('approval_expires_at','Échéance prévue (pas une action)')]:date(title,(state or {}).get(k),'SOAR · '+current)
        if decision:date('Décision humaine',decision.get('timestamp'),'SOAR · '+current)
    step('Continuité PCA/PRA','Non établie','Objectifs BIA et mesures proposées, aucune preuve de reprise réelle dans ces sources')
    notes.extend(['Rapport en lecture seule ; aucune nouvelle évaluation, décision ou action déclenchée.','L’indexation Splunk et la reprise réelle ne sont pas attestées par ces lectures.','Les objectifs RTO/RPO ne sont pas des durées de reprise mesurées.','Les identifiants et justifications peuvent être sensibles : document à usage interne, vérifier avant partage.'])
    # Keep incomparable original timestamps separate, sort only parseable aware dates.
    def order(row):
        try:
            d=datetime.fromisoformat(row['date'].replace('Z','+00:00'))
            return (0,d.timestamp()) if d.tzinfo else (1,0)
        except (ValueError,OverflowError,OSError):return (1,0)
    return {'kind':kind,'id':clean(iid if kind=='incident' else aid),'generated_at':utcnow(),'alert_id':clean(aid),'event_id':clean(eid),'incident_ids':[clean(ident(x,'incident_id')) for x in matched],'severity':clean((alert or selected).get('severity')),'simulation':clean((alert or selected).get('simulation')),'sections':sections,'steps':steps,'dates':sorted(dates,key=order),'sources':sources,'notes':notes}
