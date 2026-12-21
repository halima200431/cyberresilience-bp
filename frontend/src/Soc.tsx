import React,{useEffect,useRef,useState} from 'react'
type Row=Record<string,any>
type Call=(path:string,body?:Row)=>Promise<any>
const labels:Record<string,string>={take:'Prendre en charge',note:'Ajouter une note',monitor:'Poursuivre la surveillance',review:'Demander une revue',evaluate:'Évaluer GRC / BIA / OPA',escalate:'Demander une escalade',approve:'Approuver et créer le dossier incident',reject:'Refuser l’escalade',close:'Clôturer',qualify:'Qualifier le signal synthétique',create_alert:'Créer l’alerte SOC de recette'}
export function Soc({call,alerts,id,select,incident,register,changed}:{call:Call,register:Row[],changed:()=>void,alerts:Row[],id:string,select:(id:string)=>void,incident:(id:string)=>void}){
 const [query,search]=useState(''),[exercise,setExercise]=useState<Row>({}),[scenario,setScenario]=useState('WEB Reconnaissance')
 const [detail,setDetail]=useState<Row|null>(null),[action,act]=useState(''),[reason,note]=useState(''),[message,msg]=useState(''),[busy,lock]=useState(false)
 const draftRevision=useRef<number|null>(null),selected=useRef(id),pending=useRef(false),retry=useRef({fingerprint:'',id:''});selected.current=id
 useEffect(()=>{let alive=true;call('soc-exercises').then(r=>{if(alive)setExercise(r)}).catch(e=>{if(alive)msg(e.message)});return()=>{alive=false}},[call])
 useEffect(()=>{let alive=true;let loading=false;setDetail(null);draftRevision.current=null;act('');note('');msg('')
 async function read(){if(!id||loading||pending.current||document.hidden)return;loading=true
 try{const r=await call('soc/'+encodeURIComponent(id));if(alive&&!pending.current)setDetail(old=>!old||r.revision>=old.revision?r:old)}
 catch(e){if(alive)msg((e as Error).message)}finally{loading=false}}
 void read();const timer=window.setInterval(read,12000)
 return()=>{alive=false;window.clearInterval(timer)}},[id,call])
 function requestId(key:string){if(retry.current.fingerprint!==key)retry.current={fingerprint:key,id:crypto.randomUUID()};return retry.current.id}
 async function create(){if(pending.current)return;pending.current=true;lock(true)
 try{const r=await call('soc-exercises',{scenario,request_id:requestId('exercise:'+scenario)});setExercise(await call('soc-exercises'));select(r.id);retry.current.fingerprint=''}
 catch(e){msg((e as Error).message)}finally{pending.current=false;lock(false)}}
 async function save(e:React.FormEvent){e.preventDefault();if(pending.current||!detail)return;pending.current=true;lock(true)
 try{const r=await call('soc/'+encodeURIComponent(id),{action,reason,revision:draftRevision.current??detail.revision,request_id:requestId(JSON.stringify([id,action,reason,detail.revision]))})
 if(selected.current===id){setDetail(r);draftRevision.current=null;act('');note('');msg('Décision enregistrée');changed()}}
 catch(e){if(selected.current===id)msg((e as Error).message)}finally{pending.current=false;lock(false)}}
 const a=detail?.alert,d=detail?.evaluation?.opa_decision,c=detail?.evaluation?.context
 const processed=new Map(register.map(r=>[r.id,r]));
 const rows=alerts.filter(a=>a.attack_type_source==='soc_qualification'&&(a.alert_id?.startsWith('ALT-LIVE-')||a.detector==='random_forest'&&a.attack_type==='DDoS'))
 return <div className="split wide"><section><h2>Alertes SOC qualifiées</h2>
 <label>Rechercher <input value={query} onChange={e=>search(e.target.value)} placeholder="Identifiant, service, gravité ou menace"/></label>
 {rows.filter(a=>[a.alert_id,a.service_id,a.severity,a.attack_type,a.timestamp,a.detector,processed.get(a.alert_id)?.status].join(' ').toLowerCase().includes(query.toLowerCase())).map(a=><button className="secondary case" key={a.alert_id} aria-pressed={id===a.alert_id} onClick={()=>select(a.alert_id)}>{a.attack_type} · {a.severity}<br/>{a.service_id} · {a.timestamp} · {processed.get(a.alert_id)?.status??'À traiter'}</button>)}
 {exercise.enabled&&<details><summary>Recette isolée · données synthétiques</summary><select aria-label="Scénario de recette" value={scenario} onChange={e=>setScenario(e.target.value)}><option>WEB Reconnaissance</option><option>DDoS</option></select><button disabled={busy} onClick={create}>Ouvrir un nouveau signal synthétique</button>{exercise.ids?.map((key:string)=><button key={key} className="secondary case" onClick={()=>select(key)}>Recette {key.slice(-12)}</button>)}</details>}</section>
 <section>{a&&detail?<><header className="case-heading"><div><small>{detail.origin==='RECETTE'?'RECETTE SYNTHÉTIQUE':detail.origin} · {a.service_id}</small><h2>{a.attack_type}</h2></div><strong>{detail.status}</strong></header>
 <p>{a.alert_id} · {a.timestamp}</p><p>Gravité initiale · {a.severity}</p>
 <details><summary>Qualification et références de preuve</summary><p>{detail.key}</p><pre>{JSON.stringify(detail.evidence,null,2)}</pre></details>
 {d&&<section className="case-decision"><h3>Décision finale · {d.classification}</h3><p>{d.recommended_action} · {d.reason}</p><p>{c.risk_id} · {c.asset_id} · RTO {c.rto_minutes??'—'} min · RPO {c.rpo_minutes??'—'} min</p>
 {!detail.actions.includes('escalate')&&detail.status==='Évaluée'&&<p>Autorisation de création isolée non établie pour cette décision.</p>}</section>}
 {detail.actions.length>0&&<form className="business" onSubmit={save}><label>Action SOC <select required value={action} onChange={e=>{draftRevision.current=detail.revision;act(e.target.value)}}><option value="">Choisir une action</option>{detail.actions.map((k:string)=><option key={k} value={k}>{labels[k]}</option>)}</select></label><label>Justification <textarea required minLength={5} value={reason} onChange={e=>note(e.target.value)}/></label>{action&&draftRevision.current!==detail.revision&&<p>Le dossier a changé. Relisez la décision puis sélectionnez de nouveau l’action.</p>}<button disabled={busy||!action||draftRevision.current!==detail.revision}>Enregistrer</button></form>}
 {detail.incident_id&&<button onClick={()=>incident(detail.incident_id)}>Ouvrir l’incident simulé</button>}
 <details><summary>Historique · {detail.history.length}</summary><ol className="case-timeline">{[...detail.history].reverse().map(r=><li key={r.request_id}>{r.timestamp} · {r.actor} · {labels[r.action]} · {r.status}<p>{r.reason}</p></li>)}</ol></details></>:<p>{id?'Chargement du dossier…':'Sélectionnez une alerte ou un dossier de recette.'}</p>}
 <p role="status">{message}</p></section></div>
}
