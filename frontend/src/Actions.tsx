import React,{useEffect,useRef,useState} from 'react'
type Item=Record<string,any>
type Call=(path:string,body?:Item)=>Promise<any>
const reviewLabels:Record<string,string> = {
 create_alert:'Créer l’alerte SOC corroborée',approve_simulated:'Approuver et créer un incident simulé',evaluate:'Évaluer GRC / BIA / OPA (simulation)',qualify:'Qualifier le type d’alerte',take:'Prendre en charge',note:'Ajouter une note',confirm:'Confirmer le signal',
 false_positive:'Déclarer un faux positif',inconclusive:'Déclarer non concluant',close:'Clôturer',
}
const signalLabels:Record<string,string> = {
 ACTIVE:'Priorité active',ARCHIVE:'Archive',BLOCKED:'Signal bloqué',NO_RECENT_SCORE:'Aucun score récent',
}
export function reviewTechnical(row:Item, now:number, unavailable=false){
 const deadline=Date.parse(row.timing?.freshness_expires_utc??'')
 if(row.technical_status==='ARCHIVE'||(Number.isFinite(deadline)&&now>deadline))return 'ARCHIVE'
 if(unavailable||row.technical_status==='ACTIVE'&&!Number.isFinite(deadline))return 'BLOCKED'
 return row.technical_status
}
export function investigationContext(detail:Item,overview?:Item|null){
 const end=Date.parse(detail.timing?.window_end_utc??'');
 if(!overview||!Number.isFinite(end))return null;
 const start=end-30_000;
 const observations=overview.pipeline?.events;
 const archive=overview.rf_experimental_archive;
 const events=Array.isArray(observations)?observations.filter(event=>{
  const at=Date.parse(event?.utc??'');
  return at>=start&&at<end;
 }):null;
 const batches=Array.isArray(archive)?archive.filter(batch=>{
  const capturedUntil=Date.parse(batch?.capture_end_utc??'');
  const capturedFrom=Date.parse(batch?.capture_start_utc??'');
  if(!Number.isFinite(capturedUntil))return false;
  if(!Number.isFinite(capturedFrom))return capturedUntil>=start&&capturedUntil<end;
  return capturedFrom<=capturedUntil&&capturedUntil>start&&capturedFrom<end;
 }):null;
 return {start:new Date(start).toISOString(),end:new Date(end).toISOString(),events,batches};
}
function InvestigationContext({detail,overview}:{detail:Item,overview?:Item|null}){
 const context=investigationContext(detail,overview);
 return <details><summary>Contexte multimoteur de la fenêtre V8.1</summary>
 {context?<><p>{context.start} → {context.end}</p>
 <p>Rapprochement par horaire. Les références retenues pour la qualification sont consignées par l’analyste.</p>
 <h3>Capteurs · Observations indexées dans Splunk</h3>
 {context.events?.length?<ul>{context.events.map((event,i)=><li key={i}>
  {event.utc} · {event.source} · {event.kind} · Observation technique
 </li>)}</ul>:<p>{context.events?'Aucune observation dans l’extrait disponible pour cette fenêtre.':'Extrait des observations indisponible.'}</p>}
 <h3>Random Forest · Archive expérimentale</h3>
 {context.batches?.length?<ul>{context.batches.map((batch,i)=><li key={i}>
  Capture {batch.capture_start_utc?batch.capture_start_utc+' → ':''}{batch.capture_end_utc} · Inférence {batch.scored_utc}
  {' · '}{batch.scored_flows} flux · Expérimental, non qualifié
 </li>)}</ul>:<p>{context.batches?'Aucun lot archivé associé par l’horaire de capture.':'Archive expérimentale indisponible.'}</p>}
 </>:<p>Contexte de fenêtre indisponible.</p>}
 </details>;
}
export function Reviews({call,openSoc,open,openSimulation,rows,risks=[],selection,detail,overview,choose,visualize,updated,now,unavailable=false}:{
 openSoc?:(id:string)=>void,call:Call,open:(r:Item)=>void,rows:Item[],risks?:Item[],selection:string,detail:Item|null,
 overview?:Item|null,
 openSimulation?:(id:string)=>void,
 choose:(id:string)=>void,visualize?:(id:string,utc:string)=>void,updated:(row:Item)=>void,now:number,unavailable?:boolean,
}){
 const [filter,setFilter]=useState('all'),[message,msg]=useState(''),[error,setError]=useState('')
 const [busy,lock]=useState(false),[action,setAction]=useState(''),[reason,setReason]=useState('')
 const [severity,setSeverity]=useState('')
 const [attackType,setAttackType]=useState(''),[evidenceNote,setEvidenceNote]=useState('')
 const [confirmed,setConfirmed]=useState(false)
 const pending=useRef<{fingerprint:string,id:string,revision:number}|null>(null)
 const acting=useRef(false), selectionRef=useRef(selection)
 selectionRef.current=selection
 useEffect(()=>{
  setAction('');setReason('');setSeverity('');setAttackType('');setEvidenceNote('');setConfirmed(false);pending.current=null;msg('');setError('')
 },[selection])
 async function submit(e:React.FormEvent<HTMLFormElement>){
  e.preventDefault()
  if(unavailable||acting.current||!detail?.actions.includes(action)||(['approve_simulated','create_alert'].includes(action)&&!confirmed))return
  const fingerprint=JSON.stringify([selection,action,reason.trim(),severity,attackType.trim(),evidenceNote.trim(),confirmed])
acting.current=true
lock(true);msg('');setError('')
try{
  if(pending.current?.fingerprint!==fingerprint){
    pending.current={
      fingerprint,
      id:crypto.randomUUID(),
      revision:detail.revision
    }
  }
    const result=await call('reviews/'+encodeURIComponent(selection),{
    action,reason:reason.trim(),revision:pending.current.revision,
    request_id:action==='approve_simulated'?(detail.simulated?.approval.request_id??pending.current.id):pending.current.id,
    ...(action==='approve_simulated'?{confirmed,evaluation_id:detail.evaluation_id}:{}),...(action==='evaluate'?{severity}:{}),
    ...(action==='create_alert'?{confirmed}:{}),...(action==='qualify'?{attack_type:attackType.trim(),evidence_note:evidenceNote.trim()}:{}),
   })
   updated(result)
   if(selectionRef.current===selection){
    setAction('');setReason('');setSeverity('');setAttackType('');setEvidenceNote('');setConfirmed(false);pending.current=null
    msg(action==='approve_simulated'&&result.simulated?.incident?'Incident simulé confirmé':action==='evaluate'?'Évaluation hypothétique enregistrée':'Décision enregistrée · '+result.status)
   }
  }catch(err){if(selectionRef.current===selection)setError((err as Error).message)}
  finally{acting.current=false;lock(false)}
 }
 const visible=rows.filter(row=>filter==='all'||reviewTechnical(row,now,unavailable)===filter||row.status===filter)
 return <div className="split wide"><section><h2>Préalertes V8.1</h2>
 <label>Filtrer <select value={filter} onChange={e=>setFilter(e.target.value)}>
 <option value="all">Toutes</option><option value="ACTIVE">Priorité active</option><option value="ARCHIVE">Archives</option>
 {['À examiner','En investigation','Signal confirmé','Faux positif','Non corroborée','Clôturé'].map(x=><option key={x}>{x}</option>)}
 </select></label>
 <form onSubmit={e=>{
  e.preventDefault()
  const key=String(new FormData(e.currentTarget).get('archiveId')??'').trim()
  if(key)choose(key)
 }}>
 <label>Identifiant d’une préalerte <input name="archiveId" pattern="[a-f0-9]{64}" required/></label>
 <button disabled={busy}>Ouvrir</button></form>
 {visible.length===0&&<p>Aucune préalerte dans cette vue</p>}
 {visible.map(x=><button key={x.id} className="secondary case" aria-pressed={selection===x.id} disabled={busy} onClick={()=>choose(x.id)}>
 {x.date?.slice(0,19)??'Fenêtre inconnue'} · {x.score.toFixed(4)} · {x.status} · {signalLabels[reviewTechnical(x,now,unavailable)]}</button>)}</section>
 <section>{detail&&<><header className="case-heading"><div><small>{detail.service}</small><h2>Dossier d’investigation</h2></div><button className="secondary" title={detail.id} onClick={()=>navigator.clipboard.writeText(detail.id).then(()=>msg("Identifiant copié"),()=>setError("Copie indisponible"))}>{detail.id.slice(0,12)} · Copier</button></header>
 {visualize&&detail.timing?.window_end_utc&&<button className="subtle" onClick={()=>visualize(detail.id,detail.timing.window_end_utc)}>Visualiser la période de détection</button>}
 <div className="case-metrics">{[['Score V8.1',detail.score.toFixed(4)],['Seuil',detail.threshold],['Gravité déclarée',detail.evaluations?.find((r:Item)=>r.studio_request?.revision===detail.revision)?.input?.severity??'À évaluer'],['Qualification',detail.qualification?.qualification?.attack_type??'À qualifier']].map(([label,value])=><div key={label}><small>{label}</small><strong>{value}</strong></div>)}</div>
 <p>{detail.status} · {signalLabels[reviewTechnical(detail,now,unavailable)]} · Fenêtre {detail.date}</p>
 {reviewTechnical(detail,now,unavailable)==='ARCHIVE'&&<p>Signal technique expiré — traitement SOC toujours accessible.</p>}
 <details><summary>Preuves, provenance et réconciliation</summary><pre>{JSON.stringify({
  premier_signal:detail.first_seen_utc,preuve:detail.evidence,audit:detail.audit,
 },null,2)}</pre></details>
 <InvestigationContext detail={detail} overview={overview}/>
 <p>Type : {detail.qualification?.qualification?.attack_type??'Non qualifié'}
 {detail.qualification&&<> · Qualification humaine · {detail.qualification.actor}</>}</p>
 {detail.qualification&&<p>Éléments cités par l’analyste : {detail.qualification.qualification.evidence_note}</p>}
 <details><summary>Historique des décisions · {detail.history.length}</summary><ol className="case-timeline">{[...detail.history].reverse().map((entry:Item,i:number)=>
 <li key={entry.request_id??i}>{entry.timestamp} · {entry.actor??'Acteur non enregistré'} · {reviewLabels[entry.action]??'Décision historique'} · {entry.previous_status&&entry.previous_status!==entry.status?entry.previous_status+' → ':''}{entry.status} · {entry.reason}</li>)}</ol></details>
 {detail.actions.length>0?<form className="business case-decision" onSubmit={submit}><h3>Décision de l’analyste</h3>
 <label>Action <select value={detail.actions.includes(action)?action:''} required onChange={e=>{setAction(e.target.value);setConfirmed(false)}}>
 <option value="">Choisir une action</option>{detail.actions.map((key:string)=><option key={key} value={key}>{reviewLabels[key]}</option>)}</select></label>
 {action==='evaluate'&&<label>Gravité hypothétique <select required value={severity} onChange={e=>setSeverity(e.target.value)}>
 <option value="">Choisir</option><option value="low">Faible</option><option value="medium">Moyenne</option>
 <option value="high">Élevée</option><option value="critical">Critique</option></select></label>}
 {action==='qualify'&&<>
 <label>Type du registre GRC <select required value={attackType} onChange={e=>setAttackType(e.target.value)}><option value="">Sélectionner la menace</option>{risks.filter(r=>r.service_id===detail.service).map(r=><option key={r.risk_id} value={r.attack_type}>{r.attack_type}</option>)}</select></label>
 <label>Références aux preuves examinées <textarea required minLength={5} maxLength={1000} value={evidenceNote} onChange={e=>setEvidenceNote(e.target.value)}/></label>
 </>}
 <label>{action==='take'?'Note facultative':'Note ou justification'} <textarea value={reason} onChange={e=>setReason(e.target.value)}
  required={action!==''&&action!=='take'} minLength={action==='take'?undefined:5} maxLength={2000}/></label>
 {action==='create_alert'&&<label><input type="checkbox" required checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/> Je confirme la corroboration par les preuves citées et la gravité de l’évaluation.</label>}
 {action==='approve_simulated'&&<>
 {detail.simulated?.approval&&<p>Reprise de l’approbation. Ressaisir la justification originale : {detail.simulated.approval.reason}</p>}
 <label><input type="checkbox" required checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/> Je confirme la création dans le stockage isolé.</label></>}
 <button disabled={unavailable||busy||!detail.actions.includes(action)||(['approve_simulated','create_alert'].includes(action)&&!confirmed)}>
 {action==='approve_simulated'?reviewLabels.approve_simulated:'Enregistrer'}</button></form>:<p>{detail.action_blocker}</p>}
 {detail.alert_id&&<section><p>Alerte SOC associée · {detail.alert_id}</p>{openSoc&&<button onClick={()=>openSoc(detail.alert_id)}>Ouvrir dans le SOC</button>}</section>}
 <IsolatedDossier record={detail.simulated} open={openSimulation}/>
 {detail.operational_blocker&&<p>{detail.operational_blocker}</p>}
 {detail.evaluations?.length>0?<details><summary>Évaluations hypothétiques GRC / BIA / OPA</summary>
 {detail.evaluations.map((record:Item,i:number)=><div key={record.studio_request?.id??i}>
 <p>{record.scope==='QUALIFIED_PREALERT_PREVIEW_ONLY'?'Aperçu sur type qualifié':'Hypothèse non qualifiée'}
 {record.studio_request&&record.studio_request.revision!==detail.revision?' · Révision antérieure':''}</p>
 <p>{record.result?.context?.service_id} · Actif {record.result?.context?.asset_id} · Criticité métier {record.result?.context?.business_criticality}</p>
 <p>OPA {record.result?.opa_decision?.classification} · {record.result?.opa_decision?.escalation_required===true?'Escalade recommandée':'Escalade non recommandée'} · {record.result?.opa_decision?.reason}</p>
 <p>{record.timestamp} · {record.studio_request?.actor} · {record.result?.opa_decision?.recommended_action}
 {record.result?.opa_decision?.human_approval_required===true?' · Approbation humaine requise':''}</p>
 <details><summary>Détails techniques</summary><pre>{JSON.stringify(record,null,2)}</pre></details></div>)}</details>:<p>Aucune évaluation hypothétique enregistrée.</p>}
 {detail.dossier?.incident&&<button onClick={()=>open(detail.dossier.incident)}>Ouvrir le dossier existant</button>}</>}
 {error&&<p role="alert">{error}</p>}<p role="status">{message}</p></section></div>
}
function IsolatedDossier({record,open}:{record?:Item,open?:(id:string)=>void}){
 if(!record)return null;
 const id=record.incident?.incident_id;
 return <section><h3>Incident Manager · Simulation isolée</h3>
 <p>{record.status} · Source {record.approval?.origin} {record.approval?.key}</p>
 {id&&open&&<button className="secondary" onClick={()=>open(id)}>Suivre dans SOAR</button>}
 <details><summary>Approbation et aperçu SOAR</summary><pre>{JSON.stringify(record,null,2)}</pre></details>
 </section>
}

function SoarTimeline({dossier}:{dossier:Item}){
 const state=dossier.transport;
 const report=dossier.report;
 const event=(status:string)=>dossier.timeline?.find((entry:Item)=>entry.status===status)?.recorded_at;
 const stages=[
  ['Création de la simulation',state?.created_at],
  ['Remise au moteur',state?.dispatch_started_at],
  ['Réception confirmée par n8n',event('accepted')],
  ['Vérification GRC / BIA',report?.verified_context_at],
  ['Vérification OPA',report?.verified_opa_at],
  ['Préparation de la revue',report?.review_prepared_at],
  ['Attente de la décision',event('awaiting_approval')],
  ['Décision ou expiration',state?.decision?.timestamp??event('expired')??event('blocked')],
  ['Bilan de simulation',report?.completed_at],
  ['Compte rendu enregistré',report?.recorded_at],
 ];
 return <>
  <p>{state?.workflow_status} · {state?.dispatch_status}{state?.error_code&&' · '+state.error_code}</p>
  <p>Corrélation {state?.event_id}{report?.engine_execution_id&&' · Exécution n8n '+report.engine_execution_id}</p>
 <ol className="workflow">{stages.map(([label,at])=><li key={label}>{label}<br/>{at??'Non attesté'}</li>)}</ol>
  {state?.dispatch_started_at&&state.dispatch_completed_at&&<p>Durée de livraison vérifiée : {
   (Date.parse(state.dispatch_completed_at)-Date.parse(state.dispatch_started_at))/1000} s</p>}
  {state?.decision&&<p>{state.decision.timestamp} · {state.decision.decider_id} · {state.decision.decision} · {state.decision.reason}</p>}
  {report&&<p>Compte rendu · {report.final_status} · {report.recorded_at} · Simulation exclusivement</p>}
 </>;
}

export function SoarConsole({call,tick,initialSelection=''}:{call:Call,tick?:string,initialSelection?:string}){
 const [list,setList]=useState<Item|null>(null),[selected,select]=useState(initialSelection);
 const [dossier,setDossier]=useState<Item|null>(null),[message,setMessage]=useState('');
 const [detailUnavailable,setDetailUnavailable]=useState(false);
 const [revision,reload]=useState(0),[busy,setBusy]=useState(false),[probe,setProbe]=useState<Item|null>(null);
 const [clock,setClock]=useState(Date.now);
 useEffect(()=>{
  let active=true;
  call('isolated-soar').then(data=>{if(active)setList(data)}).catch(()=>{if(active)setList(null)});
  if(selected)call('simulated-incidents/'+encodeURIComponent(selected)).then(data=>{
   if(active){setDossier(data);setDetailUnavailable(false)}
  }).catch(()=>{if(active)setDetailUnavailable(true)});
  return ()=>{active=false};
 },[call,tick,selected,revision]);
 useEffect(()=>{
  const timer=window.setInterval(()=>setClock(Date.now()),1000);
  return ()=>window.clearInterval(timer);
 },[]);
 const refresh=()=>reload(v=>v+1);
 const engine=list?.engine;
 const detail=dossier?.incident?.incident_id===selected?dossier:null;
 const state=detail?.transport;
 const evaluation=detail?.approval?.evaluation;
 const operative=detail?.incident?.workflow_action==='request_crisis_review';
 const enabled=engine?.enabled&&engine.configured&&!engine.paused;
 const remaining=Math.max(0,Math.ceil((Date.parse(state?.approval_expires_at??'')-clock)/1000));
 async function run(path:string,body?:Item){
  if(busy)return;
  setBusy(true);setMessage('');
  try {
   const result=await call(path,body);
   if(!body)setProbe(result.engine);
   refresh();
  }catch(e){setMessage((e as Error).message)}
  finally{setBusy(false)}
 }
 return <section className="panel"><h2>SOAR · Dossiers isolés</h2>
  <p>{engine?engine.configured?'Connecteur configuré':'Connecteur non configuré':'État du moteur indisponible'}
   {' · '}{engine?.paused?'Remises suspendues':engine?.enabled?'Remises autorisées par configuration':'Remises désactivées'}</p>
 <p>Workflow {engine?.workflow??'—'} · Disponibilité {(probe??engine)?.workflow_available===true?'confirmée':(probe??engine)?.workflow_available===false?'indisponible':'non vérifiée'} · Connexion {(probe??engine)?.connectivity??'non testée'}</p>
  {(probe??engine)?.checked_at&&<p>Dernier contrôle : {(probe??engine)?.checked_at}</p>}
  {list?.admin&&engine&&<details><summary>Administration SOAR</summary>
   <p>Connexion gérée côté serveur · Notifications dans le dossier · Revue humaine obligatoire ({engine.approval_seconds} s) · Simulation exclusivement.</p>
   <button disabled={busy} onClick={()=>void run('isolated-soar?probe=true')}>Tester la connexion</button>{' '}
   <button disabled={busy} onClick={()=>void run('isolated-soar/settings',{paused:!engine.paused})}>
    {engine.paused?'Lever la suspension des remises':'Suspendre les nouvelles remises'}
   </button>
  </details>}
  <div className="split wide"><div>
   {(list?.incidents??[]).map((item:Item)=><button key={item.incident.incident_id} className="secondary case"
    aria-pressed={selected===item.incident.incident_id} onClick={()=>select(item.incident.incident_id)}>
    {item.incident.timestamp} · {item.incident.attack_type} · {item.transport.workflow_status}
   </button>)}
  </div><div>{detail&&<>
   <h3>{selected}</h3><p>{detail.incident.severity} · Origine {detail.approval.origin} · {detail.approval.key}</p>
   <p>{evaluation?.opa_decision?.recommended_action} · {evaluation?.opa_decision?.reason}</p>
   <p>Conséquences simulées : {evaluation?.context?.workaround} · RTO {evaluation?.context?.rto_minutes} min · RPO {evaluation?.context?.rpo_minutes} min</p>
   <details><summary>Preuves, GRC / BIA et OPA</summary><pre>{JSON.stringify({approval:detail.approval},null,2)}</pre></details>
   <SoarTimeline dossier={detail}/>
   {detailUnavailable&&<p>Actualisation indisponible. Dernier état lu affiché.</p>}
   {operative&&enabled&&!state?.dispatch_started_at&&<button disabled={busy||detailUnavailable}
    onClick={()=>void run('isolated-soar/'+encodeURIComponent(selected)+'/dispatch',{})}>Transmettre la simulation approuvée</button>}
   {remaining>0&&!state?.decision&&<p>Délai de revue restant : {remaining} s</p>}
   {state?.decision&&!detail.report&&<p>Décision persistée. Compte rendu du moteur en attente.</p>}
   {state?.workflow_status==='awaiting_approval'&&<Decision key={selected} id={selected} status={state}
    call={call} refresh={refresh} unavailable={detailUnavailable}/>}
  </>}</div></div>
  {message&&<p role="status">{message}</p>}
 </section>;
}
export function Decision({call,id,status,refresh,unavailable=false}:{call:Call,id:string,status:Item,refresh:()=>void,unavailable?:boolean}){
 const [message,msg]=useState(''),[busy,lock]=useState(false)
 if(!status||!status.approval_expires_at||Date.parse(status.approval_expires_at)<=Date.now()||status.decision||status.dispatch_status!=='accepted'||!['acknowledged','awaiting_approval'].includes(status.workflow_status))return null
 async function submit(e:React.FormEvent<HTMLFormElement>){
 e.preventDefault();
 if(busy||unavailable)return;
 const form=e.currentTarget,f=new FormData(form);
 lock(true);
 try{await call('incidents/'+encodeURIComponent(id)+'/decision',{username:f.get('username'),password:f.get('password'),decision:f.get('decision'),reason:f.get('reason')});form.reset();refresh()}
 catch(err){msg((err as Error).message)}finally{lock(false)}
 }
 return <form className="business" onSubmit={submit}><h3>Validation humaine</h3><input name="username" required placeholder="Compte individuel"/><input name="password" type="password" required placeholder="Mot de passe"/><select name="decision" defaultValue="" required><option value="">Décision</option><option value="approved">Approuver</option><option value="rejected">Rejeter</option></select><input name="reason" required minLength={3} placeholder="Justification"/><button disabled={busy||unavailable}>Enregistrer la décision</button>{message}</form>
}
export function Reactive({call,alerts,open,openSimulation,refresh}:{call:Call,alerts:Item[],open:(r:Item)=>void,openSimulation?:(id:string)=>void,refresh?:()=>void}){
 const [message,msg]=useState(''),[evaluations,setEvaluations]=useState<Record<string,Item>>({})
 const replay=useRef<Record<string,{reason:string,id:string}>>({})
 const [busy,setBusy]=useState(false)
 async function approve(e:React.FormEvent<HTMLFormElement>,aid:string,preview:Item){
  e.preventDefault();
  if(busy)return;
  const form=new FormData(e.currentTarget);
  const reason=String(form.get('reason')??'').trim();
  if(replay.current[aid]?.reason!==reason)replay.current[aid]={reason,id:crypto.randomUUID()};
  setBusy(true);
  try{
   const result=await call('reactive/'+encodeURIComponent(aid),{reason,confirmed:form.has('confirmed'),
    evaluation_sha256:preview.evaluation_sha256,request_id:preview.simulated?.approval.request_id??replay.current[aid].id});
   setEvaluations(prev=>({...prev,[aid]:{...preview,simulated:result,approval_available:false}}));
   msg(result.incident?'Incident simulé confirmé':result.status);
   refresh?.();
  }catch(error){msg((error as Error).message)}finally{setBusy(false)}
 }
 const rows=alerts.filter(a=>a.detector==='random_forest'&&a.attack_type==='DDoS')
 if(!rows.length)return null
 return <section><h3>Alertes réactives RF E0</h3>
 {rows.map(a=><details key={a.alert_id}><summary>{a.timestamp} · {a.severity} · {a.attack_score}</summary>
 <p>{a.alert_id} · {a.service_id} · {a.attack_type_source}</p>
 {a.attack_type_source==='soc_qualification'&&<button onClick={async()=>{
 try{const r=await call('reactive/'+encodeURIComponent(a.alert_id),{});if(r.incident)open(r.incident);else{setEvaluations(previous=>({...previous,[a.alert_id]:r}));msg(r.status)}}
 catch(e){msg((e as Error).message)}
 }}>Évaluer le risque</button>}
 {evaluations[a.alert_id]&&<><pre>{JSON.stringify(evaluations[a.alert_id].evaluation,null,2)}</pre>
 <IsolatedDossier record={evaluations[a.alert_id].simulated} open={openSimulation}/>
 {evaluations[a.alert_id].approval_available&&!evaluations[a.alert_id].simulated?.incident&&
 <form onSubmit={e=>approve(e,a.alert_id,evaluations[a.alert_id])}>
 <label>Justification <input name="reason" defaultValue={evaluations[a.alert_id].simulated?.approval.reason} required minLength={5} maxLength={2000}/></label>
 <label><input type="checkbox" name="confirmed" required/> Confirmer le stockage isolé</label>
 <button disabled={busy}>Approuver et créer un incident simulé</button></form>}</>}</details>)}{message}</section>
}
