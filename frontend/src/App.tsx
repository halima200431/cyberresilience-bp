import {Soc} from './Soc';
import {Reviews,Decision,Reactive,SoarConsole,reviewTechnical} from './Actions';
import React from 'react';
type Row = Record<string, any>;
type Page = 'bia'|'opa'|'soc'|'home'|'overview'|'workspaces'|'ai'|'network'|'incidents'|'grc'|'soar'|'continuity'|'performance'|'reports'|'services'|'archives'|'settings';
const nav: [Page,string,string][] = [['overview','Tableau de bord','▦'],['workspaces','Investigations','▧'],['soc','SOC','▤'],['ai','Intelligence artificielle','◉'],['network','Réseau & capteurs','⌁'],['incidents','Incident Manager','△'],['grc','GRC & Risques','◇'],['bia','BIA','◇'],['opa','OPA','◈'],['soar','SOAR','⌘'],['continuity','Continuité (PCA/PRA)','↻'],['performance','Analyses','▥'],['reports','Enregistrements & Rapports','▤'],['services','Intégrations','⊞'],['archives','Archives & validation','◷'],['settings','Paramètres','⚙']];
const titles: Record<Page,[string,string]> = {bia:['BIA','Continuité des services métier'],opa:['OPA','Décisions appliquées aux dossiers SOC'],soc:['SOC','Traitement des alertes qualifiées'],home:['Accueil','La plateforme IA de cyber-résilience bancaire'],overview:['Tableau de bord','Vue globale du laboratoire bancaire'],workspaces:['Investigations','Vos espaces de travail pour une cyber-résilience unifiée'],ai:['Intelligence artificielle','Détection réactive, surveillance proactive et investigation'],network:['Réseau & capteurs','Observations et qualité de collecte'],incidents:['Incidents','Qualification, criticité, suivi et preuves'],grc:['GRC & Risques','Gouvernance, contexte BIA et décisions OPA'],soar:['SOAR','Orchestration simulée et revue humaine'],continuity:['Continuité (PCA/PRA)','Préparation de la reprise et objectifs métier'],performance:['Analyses','Comparaison des performances historiques'],reports:['Enregistrements & Rapports','Evidence Center · preuves corrélées et exports'],services:['Intégrations','Inventaire et fraîcheur des services'],archives:['Archives & validation','Résultats expérimentaux versionnés'],settings:['Paramètres','Préférences locales et accès au laboratoire']};
const list = (x:any):Row[] => Array.isArray(x)?x.filter(v=>v&&typeof v==='object'):[];
const value = (x:any):string => x==null?'—':typeof x==='boolean'?(x?'Oui':'Non'):typeof x==='number'?x.toLocaleString('fr-FR',{maximumFractionDigits:4}):typeof x==='object'?JSON.stringify(x):String(x);
const pct=(x:any)=>typeof x==='number'?`${(x*100).toFixed(2).replace('.',',')} %`:'—';
const count=(x:any)=>Array.isArray(x)?x.length:null;
const enc=encodeURIComponent;
const ST='http://127.0.0.1:8518';
async function request(path:string, body?:Row){const r=await fetch('/studio-api/'+path,{credentials:'same-origin',cache:'no-store',...(body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{})}); const d=await r.json().catch(()=>null);if(!r.ok)throw new Error(typeof d?.detail==='string'?d.detail:`HTTP ${r.status}`);return d;}
const Brand=()=> <div className="brand"><span className="logo"><svg viewBox="0 0 40 40" aria-hidden="true"><path d="M20 2 36 11 36 29 20 38 4 29 4 11Z M4 11 20 20 36 11 M20 20V38 M12 7 28 16 28 25 20 30" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinejoin="round"/></svg></span><div><b>RESILIX <em>AI</em></b><small>Studio</small></div></div>;
const Panel=({title,children,extra=''}:{title?:string,children:React.ReactNode,extra?:string})=><section className={'panel '+extra}>{title&&<h3>{title}</h3>}{children}</section>;
const Empty=({text='Aucune donnée confirmée dans ce périmètre.'}:{text?:string})=><div className="empty"><span>◇</span>{text}</div>;
const Badge=({x}:{x:any})=><span className={'badge '+(/critical|high|blocked|absent|stale|not_running/i.test(String(x))?'warn':/fresh|running|present|approved/i.test(String(x))?'ok':'')}>{value(x)}</span>;
const Kpi=({items}:{items:[string,any,string][]})=><div className="kpis">{items.map(([label,v,scope])=><div className="kpi" key={label}><span className="kpi-icon">◈</span><div><small>{label}</small><strong>{value(v)}</strong><small>{scope}</small></div></div>)}</div>;
function Table({rows,cols,onPick,selected}:{rows:any,cols:string[],onPick?:(r:Row)=>void,selected?:Row|null}){const data=list(rows);return data.length?<div className="table-wrap"><table><thead><tr>{cols.map(k=><th key={k}>{k.replaceAll('_',' ')}</th>)}{onPick&&<th>Détail</th>}</tr></thead><tbody>{data.map((r,i)=><tr key={i} className={selected===r?'selected':''}>{cols.map(k=><td key={k}>{/severity|status|availability|state|risk_level/.test(k)?<Badge x={r[k]}/>:value(r[k])}</td>)}{onPick&&<td><button className="subtle" onClick={()=>onPick(r)}>Ouvrir →</button></td>}</tr>)}</tbody></table></div>:<Empty/>}
function Fields({data}:{data:any}){return data&&typeof data==='object'&&!Array.isArray(data)?<div className="fields">{Object.entries(data).map(([k,v])=><div key={k}><small>{k.replaceAll('_',' ')}</small>{typeof v==='object'&&v!==null?<details><summary>Consulter</summary><pre>{JSON.stringify(v,null,2)}</pre></details>:<b>{value(v)}</b>}</div>)}</div>:<Empty/>}
function rfScoreRows(batches:unknown){
 return list(batches).flatMap(batch=>list(batch.scores).map(score=>({
  début_capture_utc:batch.capture_start_utc,fin_capture_utc:batch.capture_end_utc,
  inférence_utc:batch.scored_utc,classe:score.label,score:score.score,
  statut_qualification:'Expérimental · non qualifié',
 })));
}
export function RandomForest({live,detections}:{live:Row,detections:unknown}){
 const current=live.rf?.bank_experiment;
 const archive=live.rf_experimental_archive;
 const columns=['début_capture_utc','fin_capture_utc','inférence_utc','classe','score','statut_qualification'];
 const currentRows=rfScoreRows([current]);
 return <>
  <Panel title="RF bancaire · Lot courant">
   <Fields data={current?{statut:current.status,début_capture_utc:current.capture_start_utc,
    fin_capture_utc:current.capture_end_utc,flux_exploitables:current.data_bearing_flows,flux_scorés:current.scored_flows}:null}/>
   {currentRows.length>0&&<Table rows={currentRows} cols={columns}/>}
  </Panel>
  <Panel title="RF bancaire · Inférences expérimentales archivées">
   <p>Capture locale · équivalence avec l’entraînement non établie.</p>
   {Array.isArray(archive)?archive.length>0?<Table rows={rfScoreRows(archive)} cols={columns}/>:
    <Empty text="Aucune inférence expérimentale archivée."/>:<Empty text="Historique expérimental indisponible."/>}
  </Panel>
  <Panel title="RF · Prédictions persistées par l’API">
   <Table rows={list(detections).map(row=>({...row,statut_qualification:'Prédiction · qualification SOC distincte'}))}
    cols={['event_id','predicted_label','attack_score','model_version','timestamp','statut_qualification']}/>
  </Panel>
 </>;
}
type TimeRange={start:number,end:number};
const observationKeys=['nginx','application','suricata','tstat','wazuh','aminer'];
const scoreThreshold=.8223336775570512;
export function utcEpoch(raw:unknown){
 return typeof raw==='string'&&/(?:Z|[+-]\d{2}:\d{2})$/i.test(raw)?Date.parse(raw):NaN;
}
export function timeRange(anchor:number,minutes:number,zoom:TimeRange|null):TimeRange{
 return zoom??{start:anchor-minutes*60000,end:anchor};
}
export function zoomRange(range:TimeRange, center=(range.start+range.end)/2){
 const half=Math.max(60000,(range.end-range.start)/4);
 return {start:center-half,end:center+half};
}
export function utcTicks({start,end}:TimeRange){
 const steps=[30,60,120,180,300,600,900,1800,3600,7200,10800,14400,21600,43200,86400];
 const step=(steps.find(x=>x*1000>=(end-start)/5)??86400)*1000;
 const ticks=[];
 for(let tick=Math.ceil(start/step)*step;tick<=end;tick+=step)ticks.push(tick);
 return ticks;
}
export function temporalRows(rows:any,stamp:string,keys:string[],range?:TimeRange){
 return list(rows).map(r=>({row:r,t:utcEpoch(r[stamp])}))
  .filter(({row,t})=>Number.isFinite(t)&&(!range||range.start<=t&&t<=range.end)&&keys.some(k=>Number.isFinite(row[k])))
  .sort((a,b)=>a.t-b.t);
}
export function observationSeries(rows:any, seconds:number){
 if(seconds!==30)return [];
 return list(rows).flatMap(row=>{
  const start=utcEpoch(row.start_utc);
  return Number.isFinite(start)?[{...row,window_end_utc:new Date(start+seconds*1000).toISOString()}]:[];
 });
}
function Line({rows,keys,range,maxY,threshold,onZoom}:{rows:any,keys:string[],range:TimeRange,maxY?:number,threshold?:number,onZoom:(t:number)=>void}){
 const stamp='window_end_utc', available=temporalRows(rows,stamp,keys), data=temporalRows(rows,stamp,keys,range);
 const w=600,h=238,p=45,{start,end}=range;
 const max=maxY??Math.max(1,...data.flatMap(({row})=>keys.flatMap(k=>Number.isFinite(row[k])?[row[k]]:[])));
 const colors=['#a83d70','#ef650b','#eab05a','#59676b','#a74c53','#4b8479'];
 const px=(t:number)=>p+(t-start)*(w-p*2)/(end-start);
 const py=(v:number)=>h-p-v/max*(h-p*2);
 const label=(t:number)=>new Date(t).toISOString().slice(end-start>3600000?5:11,16).replace('T',' ');
 const gaps=data.some(({t},i)=>i>0&&t-data[i-1].t>30000);
 return <><svg role="group" aria-label="Série temporelle UTC. Sélectionner un point pour zoomer." viewBox={`0 0 ${w} ${h}`} className="chart">
 {[0,.25,.5,.75,1].map(t=><g key={t}><line x1={p} x2={w-p} y1={py(max*t)} y2={py(max*t)} className="gridline"/><text x={p-5} y={py(max*t)+4} textAnchor="end">{Number((max*t).toFixed(2))}</text></g>)}
 {utcTicks(range).map(t=><g key={t}><line x1={px(t)} x2={px(t)} y1={p} y2={h-p+4} className="gridline"/><text x={px(t)} y={h-20} textAnchor="middle">{label(t)}</text></g>)}
 {keys.map((k,i)=>{
  const color=colors[i%colors.length];
  return <g key={k}>{data.map(({row,t},j)=>{
   if(!Number.isFinite(row[k]))return null;
   const prev=data[j-1];
   const tip=threshold===undefined?`Fenêtre ${row.start_utc} → ${row[stamp]} · ${k} : ${row[k]} observations`:
    `Fin ${row[stamp]} · Score ${row[k]} · Seuil ${threshold} · ${k}${row.scored_utc?' · Calcul '+row.scored_utc:''}`;
   return <g key={j}>{prev&&t>prev.t&&t-prev.t<=30000&&Number.isFinite(prev.row[k])&&
    <line x1={px(prev.t)} y1={py(prev.row[k])} x2={px(t)} y2={py(row[k])} stroke={color} strokeWidth="2.8"/>}
    <circle cx={px(t)} cy={py(row[k])} r="3" fill={color} role="button" tabIndex={0} aria-label={tip}
     onClick={()=>onZoom(t)} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();onZoom(t)}}}><title>{tip}</title></circle></g>;
  })}</g>;
 })}
 {threshold!==undefined&&<line x1={p} x2={w-p} y1={py(threshold)} y2={py(threshold)} stroke="#df821e" strokeDasharray="6 4"/>}
 </svg><div className="legend">{keys.map((k,i)=><span key={k}><i style={{background:colors[i%colors.length]}}/>{k}</span>)}</div>
 <small>Horizon UTC · {new Date(start).toISOString()} → {new Date(end).toISOString()}</small>
 <p>{available.length?`Bornes des données fournies : ${new Date(available[0].t).toISOString()} → ${new Date(available.at(-1)!.t).toISOString()}.`:'Aucune donnée fournie pour cette série.'}</p>
 {!data.length?<p>Aucune donnée disponible sur la période sélectionnée.</p>:
  (gaps||data[0].t>start+30000||data.at(-1)!.t<end-30000)&&<p>Période partiellement renseignée. Les blancs indiquent des fenêtres sans données.</p>}
 </>;
}
export function v81Series(live:Row){
 const scores=new Map<string,Row>();
 for(const [key,series] of [['Historique',live.v81?.history?.scores],['Récent',live.v81?.current_scores]] as const){
  for(const row of list(series)){
   const t=utcEpoch(row.window_end_utc);
   if(Number.isFinite(t)&&Number.isFinite(row.score))scores.set(new Date(t).toISOString(),{
    window_end_utc:row.window_end_utc,scored_utc:Number.isFinite(utcEpoch(row.scored_utc))?row.scored_utc:null,[key]:row.score,
   });
  }
 }
 return [...scores.values()];
}
function V81Chart({live,range,onZoom}:{live:Row,range:TimeRange,onZoom:(t:number)=>void}){
 return <Line rows={v81Series(live)} keys={['Historique','Récent']} range={range} onZoom={onZoom} maxY={1} threshold={scoreThreshold}/>;
}
const reviewLabels:Record<string,string>={ACTIVE:'Priorité active',ARCHIVE:'Archive',BLOCKED:'Signal bloqué ou indisponible',NO_RECENT_SCORE:'Aucun score récent'};
export function dashboardCounts(summary:Row|null,now:number,unavailable:boolean){
 if(!summary||unavailable)return {active:null,pending:null,investigating:null,closed:null,open:null};
 const active=summary.counts.active===1&&summary.active&&reviewTechnical(summary.active,now)==='ARCHIVE'?0:summary.counts.active;
 return {...summary.counts,active};
}
function DashboardReviews({summary,now,unavailable,open,visualize}:{summary:Row|null,now:number,unavailable:boolean,open:(id:string)=>void,visualize:(id:string,utc:string)=>void}){
 const totals=dashboardCounts(summary,now,unavailable);
 const latest=unavailable?null:summary?.latest;
 const openRows=unavailable?[]:list(summary?.items).filter(row=>row.status!=='Clôturé').slice(0,8);
 const signal=latest?reviewTechnical(latest,now):null;
 const timing=latest?.timing;
 const activeSignal=summary?.active;
 const expires=Date.parse(activeSignal?.timing?.freshness_expires_utc??'');
 const scored=Date.parse(timing?.scored_utc??'');
 return <Panel title="Préalertes V8.1">
 <Kpi items={[[ 'Techniquement actives',totals.active,'Signal'],['À examiner',totals.pending,'Journal'],['En investigation',totals.investigating,'Journal'],['Clôturées',totals.closed,'Journal']]}/>
 {latest?<><h4>Dernière préalerte enregistrée</h4>
 <p>{latest.service} · Score {value(latest.score)} · Seuil {String(latest.threshold)} · {signal?reviewLabels[signal]:null} · {latest.status}</p>
 {signal==='ARCHIVE'&&<p>Signal technique expiré — traitement SOC toujours accessible.</p>}
 <Fields data={{fin_de_fenêtre_utc:timing?.window_end_utc,calcul_utc:timing?.scored_utc,
  premier_constat_utc:timing?.first_seen_utc,actualisation_utc:timing?.assessed_utc,
  âge_depuis_calcul_s:Number.isFinite(scored)&&now>=scored?Math.floor((now-scored)/1000):null,
  fenêtre_vers_calcul_s:timing?.window_to_score_s,calcul_vers_premier_constat_s:timing?.score_to_first_seen_s}}/>
 <button className="subtle" onClick={()=>open(latest.id)}>Ouvrir l’investigation →</button>
 {Number.isFinite(utcEpoch(timing?.window_end_utc))&&<button className="subtle" onClick={()=>visualize(latest.id,timing.window_end_utc)}>Visualiser la période de détection</button>}</>:<Empty/>}
 {!unavailable&&activeSignal&&reviewTechnical(activeSignal,now)==='ACTIVE'&&Number.isFinite(expires)&&
 <p>Fraîcheur restante au maximum · {Math.max(0,Math.ceil((expires-now)/1000))} s. La priorité peut prendre fin plus tôt.</p>}
 {openRows.length>0&&<><h4>Non clôturées · {openRows.length} affichée(s) sur {totals.open}</h4>
 <Table rows={openRows.map(row=>({...row,signal:reviewLabels[reviewTechnical(row,now)]}))}
 cols={['date','service','signal','status']} onPick={row=>open(row.id)}/></>}
 </Panel>;
}

function Donut({rows,field}:{rows:any,field:string}){const data=list(rows);if(!data.length)return <Empty/>;const groups:Record<string,number>={};data.forEach(r=>{const k=value(r[field]);groups[k]=(groups[k]||0)+1});const colors=['#722147','#eb680b','#f5b744','#b75176','#537d76'];let a=0;const parts=Object.entries(groups).map(([k,n],i)=>{const start=a;a+=n/data.length*360;return {k,n,color:colors[i%5],start,end:a}});return <div className="donut-layout"><div className="donut" style={{background:`conic-gradient(${parts.map(p=>`${p.color} ${p.start}deg ${p.end}deg`).join(',')})`}}><div><strong>{data.length}</strong><small>éléments chargés</small></div></div><div className="legend vertical">{parts.map(p=><span key={p.k}><i style={{background:p.color}}/>{p.k} · {p.n}</span>)}</div></div>}
function Bars({rows,keys}:{rows:Row[],keys:string[]}){return rows.length?<div className="bars">{rows.map((r,i)=><div className="bar-row" key={i}><b>{value(r.model)}</b><div>{keys.map((k,j)=><div className="bar-track" key={k}><div style={{width:`${Math.min(100,Math.max(0,Number(r[k])*100))}%`,background:['#e94c0a','#81224b','#ffbc57'][j%3]}}/><small>{k} {pct(r[k])}</small></div>)}</div></div>)}</div>:<Empty/>}
const initialExercise={rto_minutes:240,detection_ai:60,detection_rules:195,phase_after_start:180,downstream:120,recovery:3600};
type State={soarKey:string,chartError:string,chartMinutes:number,chartZoom:TimeRange|null,chartEpisode:string|null,reviewKey:string,clock:number,page:Page,stage:'home'|'login'|'app',theme:'light'|'dark',data:Row,errors:Row,busy:boolean,message:string,query:string,filter:string,tab:string,selection:Row|null,detail:Row|null,report:Row|null,exercise:typeof initialExercise,result:Row|null,offset:number,reportKind:'incident'|'alert'};
export default class App extends React.Component<Record<string,never>,State>{
 state:State={soarKey:'',chartError:'',chartMinutes:15,chartZoom:null,chartEpisode:null,reviewKey:'',clock:Date.now(),page:'overview',stage:'home',theme:'light',data:{},errors:{},busy:false,message:'',query:'',filter:'Toutes',tab:'',selection:null,detail:null,report:null,exercise:{...initialExercise},result:null,offset:0,reportKind:'incident'};
 mounted=true;
 timer?:number;
 clockTimer?:number;
 componentDidMount(){this.mounted=true;this.clockTimer=window.setInterval(()=>{if(this.state.data.reviewSummary?.active?.fresh)this.setState({clock:Date.now()})},1000);this.timer=window.setInterval(()=>{const s=this.state;if(s.stage==='app'&&!s.offset&&!document.hidden){if(s.page==='incidents'&&s.selection){if(!s.busy)this.pick(s.selection);}else if(['overview','network','ai','services','soar','incidents','workspaces'].includes(s.page))this.refresh()}},7000);request('session').then(d=>{if(d.authenticated){this.setState({stage:'app'});this.refresh()}}).catch(()=>{});}
 componentWillUnmount(){window.clearInterval(this.timer);window.clearInterval(this.clockTimer);this.mounted=false}
 openSimulation=(id:string)=>{this.go('soar');this.setState({soarKey:id})};
 go=(page:Page)=>{const paginated=this.state.offset>0;this.setState({page,soarKey:'',query:'',filter:'Toutes',tab:'',selection:null,detail:null,report:null,offset:0,message:''},()=>{if(paginated)this.refresh()})};
 livePending=false;
 liveEpoch=0;
 reviewRequest=0;
 chooseReview=(id:string, navigate=false)=>{
  if(!/^[a-f0-9]{64}$/.test(id))return;
  this.setState(state=>({...state,reviewKey:id,...(navigate?{page:'workspaces' as const,tab:'',offset:0}:{})}),()=>void this.refreshLive(true));
 };
 applyReview=(row:Row)=>{
  this.reviewRequest++;
  this.setState(state=>{
   const previous=state.data.reviewSummary;
   if(!previous)return null;
   const counts={...previous.counts};
   const old=previous.selected?.id===row.id?previous.selected:previous.items.find((item:Row)=>item.id===row.id);
   if(old&&old.status!==row.status){
    const keys:Record<string,string>={'À examiner':'pending','En investigation':'investigating','Clôturé':'closed'};
    if(keys[old.status])counts[keys[old.status]]--;
    if(keys[row.status])counts[keys[row.status]]++;
    counts.open+=Number(old.status==='Clôturé')-Number(row.status==='Clôturé');
   }
   const patch=(item:Row|null)=>item?.id===row.id?row:item;
   const summary={...previous,counts,items:previous.items.map(patch),latest:patch(previous.latest),
      active:patch(previous.active),selected:state.reviewKey===row.id?row:previous.selected};
   return {data:{...state.data,reviewSummary:summary}};
  },()=>void this.refreshLive(true));
 };
 refreshLive=async(force=false)=>{
  if(this.livePending&&!force)return;
  this.livePending=true;
  const epoch=this.liveEpoch, revision=++this.reviewRequest, key=this.state.reviewKey;
  const current=()=>this.mounted&&epoch===this.liveEpoch&&revision===this.reviewRequest;
  try{
   const summary=await request('reviews?summary=true'+(key?'&key='+enc(key):''));
   if(!summary||!Array.isArray(summary.items)||!summary.counts)throw new Error('Lecture SOC non confirmée');
   if(current())this.setState(state=>{
    const errors={...state.errors};
    delete errors.reviews;
    if(summary.live)delete errors.live;
    else errors.live='Instantané SOC indisponible';
    return {data:{...state.data,live:summary.live,reviewSummary:summary},errors,clock:Date.now()};
   });
  }catch(err){
   if(current())this.setState(state=>({
    data:{...state.data,live:null},
    errors:{...state.errors,reviews:String((err as Error).message??'Lecture SOC non confirmée')},
   }));
  }finally{if(revision===this.reviewRequest)this.livePending=false;}
 };
 refresh=async()=>{
  void this.refreshLive();
  if(this.state.busy)return;
  this.setState({busy:true,message:''});
  const epoch=this.liveEpoch;
  const names=['soc-register','alerts','incidents','detections','surveillance','health','catalog','science']
   .filter(k=>!['catalog','science'].includes(k)||!this.state.data[k]);
  const results=await Promise.allSettled(names.map(k=>request(['catalog','science','soc-register'].includes(k)?k:'read/'+k)));
  if(this.mounted&&epoch===this.liveEpoch)this.setState(state=>{
   const data:Row={...state.data};
   const errors:Row={};
   for(const key of ['live','reviews'])if(state.errors[key])errors[key]=state.errors[key];
   results.forEach((result,i)=>{
    if(result.status==='fulfilled')data[names[i]]=result.value;
    else errors[names[i]]=String(result.reason?.message??'Lecture non confirmée');
   });
   return {data,errors,busy:false};
  });
 };
 login=async(e:React.FormEvent<HTMLFormElement>)=>{e.preventDefault();const form=e.currentTarget;const f=new FormData(form);form.reset();this.setState({busy:true,message:''});try{await request('login',{username:f.get('username'),password:f.get('password')});this.setState({stage:'app',page:'overview',busy:false,message:''},()=>this.refresh());}catch(err){this.setState({message:(err as Error).message,busy:false})}};
 logout=async()=>{try{await request('logout',{});this.liveEpoch++;this.reviewRequest++;this.livePending=false;this.setState({stage:'home',reviewKey:'',busy:false,data:{},errors:{},selection:null,report:null,detail:null,result:null,message:''})}catch(e){this.setState({message:(e as Error).message})}};
 pick=async(r:Row)=>{const iid=r.incident_id;if(this.state.selection!==r)this.setState({selection:r,detail:null,report:null,message:''});if(!iid)return;const calls=await Promise.allSettled(['detail','evaluation','status'].map(k=>request(`incidents/${enc(iid)}/${k}`)));if(this.state.selection===r)this.setState({detail:Object.fromEntries(calls.map((v,i)=>[['detail','evaluation','status'][i],v.status==='fulfilled'?v.value:null]))})};
 pageMore=async(delta:number)=>{const name=this.state.page==='reports'&&this.state.reportKind==='alert'?'alerts':'incidents';const offset=Math.max(0,this.state.offset+delta);try{const rows=await request(`read/${name}?offset=${offset}`);this.setState(s=>({data:{...s.data,[name]:rows},offset,selection:null,detail:null,report:null,message:''}))}catch(e){this.setState({message:(e as Error).message})}};
 loadReport=async()=>{const {selection,reportKind}=this.state;const id=selection?.[reportKind+'_id'];if(!id)return;this.setState({message:'',report:null});try{const report=await request(`report/${reportKind}/${enc(id)}`);if(this.state.selection===selection)this.setState({report})}catch(e){this.setState({message:(e as Error).message})}};
 simulate=async(e:React.FormEvent)=>{e.preventDefault();this.setState({result:null,message:''});try{this.setState({result:await request('continuity',this.state.exercise)})}catch(e){this.setState({message:(e as Error).message})}};
 download=async()=>{const {report,reportKind,selection}=this.state;if(!report||!selection)return;try{const response=await fetch(`/studio-api/report/${reportKind}/${enc(selection[reportKind+'_id'])}/pdf`,{cache:'no-store'});if(!response.ok)throw Error(`PDF non confirmé · HTTP ${response.status}`);this.save(await response.blob(),'RESILIX_Rapport.pdf')}catch(e){this.setState({message:(e as Error).message})}};
 save=(blob:Blob,name:string)=>{const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
 switchTheme=()=>this.setState(s=>({theme:s.theme==='light'?'dark':'light'}));
 fallback=(label='Ouvrir les actions métier dans Streamlit')=><a className="secondary" href={ST} target="_blank" rel="noreferrer">{label} ↗</a>;
 filtered=(rows:any)=>list(rows).filter(r=>(!this.state.query||Object.values(r).filter(x=>typeof x!=='object').join(' ').toLowerCase().includes(this.state.query.toLowerCase()))&&(this.state.filter==='Toutes'||r.severity===this.state.filter));
 filters=(rows:any)=><div className="filters"><input aria-label="Rechercher" placeholder="Rechercher un ID, service, menace…" value={this.state.query} onChange={e=>this.setState({query:e.target.value})}/><select aria-label="Gravité" value={this.state.filter} onChange={e=>this.setState({filter:e.target.value})}><option>Toutes</option>{[...new Set(list(rows).map(r=>r.severity).filter(Boolean))].map(k=><option key={k}>{k}</option>)}</select></div>;
 tabs=(names:string[])=><div className="tabs">{names.map(n=><button key={n} className={(this.state.tab||names[0])===n?'active':''} onClick={()=>this.setState({tab:n})}>{n}</button>)}</div>;
 hero=()=> <div className="hero-art"><img src="/assets/sunset_hero.webp" alt="Bouclier bancaire orange et orbites lumineuses"/></div>;
 shortcuts=()=> <div className="shortcut-grid">{(['ai','grc','soar','continuity'] as Page[]).map(p=><button key={p} onClick={()=>this.go(p)}><span>◇</span><b>{titles[p][0]}</b><small>{titles[p][1]}</small><em>→</em></button>)}</div>;
 renderLanding(){const {stage,message,busy}=this.state;return <div className="public"><header className="public-nav"><Brand/><button className="secondary" onClick={this.switchTheme}>☾ / ☀</button><button onClick={()=>this.setState({stage:'login',message:''})}>Se connecter</button></header>{stage==='home'?<><div className="landing-hero"><div><span className="eyebrow">▥ Banque & services financiers</span><h1>La plateforme IA de <em>cyber-résilience bancaire</em></h1><p>Détection proactive des menaces, gestion des risques et préparation de la continuité d’activité.</p><div className="actions"><button onClick={()=>this.setState({stage:'login'})}>Accéder au Studio →</button><a className="secondary" href="#modules">Découvrir les modules</a></div></div>{this.hero()}</div><div className="feature-strip" id="modules">{['IA & SOC','GRC & OPA','Continuité d’activité','Déploiement local'].map(t=><div key={t}><span>◇</span>{t}</div>)}</div></>:<div className="login-layout"><form onSubmit={this.login} className="login-form"><Brand/><h1>Connexion à votre espace</h1><label>Compte individuel<input name="username" required/></label><label>Mot de passe<input name="password" type="password" required/></label>{message&&<div role="alert" className="notice">{message}</div>}<button disabled={busy}>{busy?'Vérification…':'Se connecter'}</button><button type="button" className="secondary" onClick={()=>this.setState({stage:'home'})}>Retour à l’accueil</button></form><img src="/assets/sunset_bank.webp" alt="Illustration du bâtiment RESILIX BANK"/></div>}</div>}
 chartRange(live:Row){
  const anchor=utcEpoch(live.generated_utc);
  return timeRange(Number.isFinite(anchor)?anchor:this.state.clock,this.state.chartMinutes,this.state.chartZoom);
 }
 selectHorizon=(minutes:number)=>this.setState({chartMinutes:minutes,chartZoom:null,chartEpisode:null,chartError:''});
 zoomAt=(center?:number)=>this.setState({chartZoom:zoomRange(this.chartRange(this.state.data.live??{}),center)});
 visualizeEpisode=(id:string,utc:string)=>{
  const t=utcEpoch(utc);
  if(!/^[a-f0-9]{64}$/.test(id)||!Number.isFinite(t))return;
  this.setState(state=>({...state,chartZoom:{start:t-450000,end:t+450000},chartEpisode:id,chartError:'',
   ...(state.page==='workspaces'?{page:'ai' as const,tab:'Modèles de détection'}:{})}));
 };
 setCustomPeriod=(startUtc:string,endUtc:string)=>{
  const start=utcEpoch(startUtc+'Z'),end=utcEpoch(endUtc+'Z');
  if(!Number.isFinite(start)||!Number.isFinite(end)||end-start<120000||end-start>86400000){
   this.setState({chartError:'Choisir deux bornes UTC séparées de 2 minutes à 24 heures.'});
   return;
  }
  this.setState({chartZoom:{start,end},chartEpisode:null,chartError:''});
 };
 temporalControls=()=>{const s=this.state;return <div className="actions">
 <label>Horizon commun UTC <select value={s.chartMinutes} onChange={e=>this.selectHorizon(Number(e.target.value))}>
 <option value={15}>15 minutes</option><option value={60}>1 heure</option><option value={360}>6 heures</option><option value={1440}>24 heures</option>
 </select></label>
 <button className="secondary" onClick={()=>this.zoomAt()}>Zoomer</button>
 <button className="secondary" disabled={!s.chartZoom} onClick={()=>this.selectHorizon(s.chartMinutes)}>Réinitialiser le zoom</button>
 <details><summary>Période personnalisée</summary><form onSubmit={e=>{
  e.preventDefault();
  const fields=new FormData(e.currentTarget);
  this.setCustomPeriod(String(fields.get('chartStart')??''),String(fields.get('chartEnd')??''));
 }}>
 <label>Début UTC <input type="datetime-local" name="chartStart" required/></label>
 <label>Fin UTC <input type="datetime-local" name="chartEnd" required/></label>
 <button className="secondary">Appliquer</button>
 </form></details>{s.chartError&&<small role="alert">{s.chartError}</small>}
 {s.chartEpisode&&<small>Épisode · {s.chartEpisode.slice(0,12)}</small>}
 </div>};
 renderPage(){const s=this.state,d=s.data,l=d.live??{},p=l.pipeline??{},c=d.catalog??{},science=d.science??{},selected=s.selection,detail=s.detail??{},models=list(science.v81),alerts=d.alerts,incidents=d.incidents;const range=this.chartRange(l);const activity=<Line rows={observationSeries(p.windows,30)} keys={observationKeys} range={range} onZoom={this.zoomAt}/>;const modelsPanel=<Panel title="Performances historiques des modèles"><Bars rows={models} keys={['precision','recall','f1']}/></Panel>;const incidentTable=<Table rows={this.filtered(incidents)} cols={['incident_id','attack_type','severity','service_id','timestamp']} onPick={this.pick} selected={selected}/>;
 switch(s.page){case 'overview':return <div className="dashboard"><div className="main-zone"><h2>Bonjour.</h2>{this.temporalControls()}<Kpi items={[["Alertes",count(alerts),'Page chargée'],['Incidents',count(incidents),'Page chargée'],['Fenêtres',p.window_count,'Pipeline'],['Préparation IA',l.live_scoring_ready===false?'Non certifiée':null,'Expérimentale']]}/><div className="split wide"><Panel title="Évolution des observations">{activity}</Panel><Panel title="Répartition des alertes"><Donut rows={alerts} field="attack_type"/></Panel></div><DashboardReviews summary={d.reviewSummary??null} now={s.clock} unavailable={!!s.errors.reviews} open={id=>this.chooseReview(id,true)} visualize={this.visualizeEpisode}/>
 <Panel title="Scores V8.1 · récents et historiques"><V81Chart live={l} range={range} onZoom={this.zoomAt}/></Panel><Panel title="Incidents récents"><Table rows={list(incidents).slice(0,6)} cols={['incident_id','attack_type','severity','timestamp']}/><button className="subtle" onClick={()=>this.go('incidents')}>Voir tous les incidents →</button></Panel></div><aside className="right-zone"><Panel title="Accès rapides">{this.shortcuts()}</Panel><Panel title="Activité récente"><Table rows={list(p.events).slice(0,6)} cols={['source','kind','utc']}/></Panel></aside></div>;
 case 'bia':return <Panel title="Continuité par service · objectifs du laboratoire"><Table rows={c.bia} cols={['service_id','name','criticality','rto_minutes','rpo_minutes','workaround']}/></Panel>;
 case 'opa':return <Panel title="Décisions finales des dossiers SOC"><Table rows={list(d['soc-register']).filter(r=>r.recommendation)} cols={['id','origin','classification','recommendation','policy_version','reason','status']} onPick={r=>{this.go('soc');this.setState({selection:{alert_id:r.id}})}}/></Panel>;
 case 'soc':return <Soc call={request} alerts={list(alerts)} id={s.selection?.alert_id??''} select={id=>this.setState({selection:{alert_id:id}})} register={list(d['soc-register'])} changed={this.refresh} incident={id=>{this.go('incidents');this.setState({soarKey:id})}}/>;
 case 'workspaces':return <details><summary>Signaux Random Forest qualifiés</summary>{list(alerts).filter(r=>r.detector==='random_forest'&&r.attack_type_source==='soc_qualification').map(r=><button key={r.alert_id} onClick={()=>{this.go('soc');this.setState({selection:{alert_id:r.alert_id}})}}>{r.timestamp} · {r.attack_type}</button>)}</details>;
 case 'ai':return <>{this.temporalControls()}{this.tabs(['Modèles de détection','SOC Live','Prédictions RF','Scores stockés'])}{(!s.tab||s.tab==='Modèles de détection')?<><div className="split"><Panel title="Random Forest E0 · réactif"><Kpi items={[["F1 historique",pct(science.rf?.F1),'CICIDS2017'],['Précision',pct(science.rf?.precision),'Test historique']]}/><Fields data={science.rf}/></Panel><Panel title="Gradient Boosting V8.1 · proactif"><Kpi items={[["Rappel",pct(models.find(r=>r.model==='ai')?.recall),'Historique'],['MTTD',science.timing?.paired_ai_mttd!=null?science.timing.paired_ai_mttd+' s':null,'Deux épisodes']]}/><V81Chart live={l} range={range} onZoom={this.zoomAt}/></Panel></div>{modelsPanel}</>:s.tab==='SOC Live'?<><Panel title="Collecte actuelle">{activity}</Panel><Panel title="Observations"><Table rows={p.events} cols={['utc','source','kind','http_status']}/></Panel></>:s.tab==='Investigation V8.1'?<><Panel title="Revue de préalertes expérimentales"><Fields data={l.v81_review}/><Fields data={l.v81_audit_context}/></Panel><Panel title="Scores V8.1 · récents et historiques"><V81Chart live={l} range={range} onZoom={this.zoomAt}/></Panel><Panel title="Évolution des observations">{activity}</Panel></>:s.tab==='Prédictions RF'?<RandomForest live={l} detections={d.detections}/>:<Panel title="Surveillance stockée"><Table rows={list(d.surveillance).map(r=>({...r.score,ingested_at:r.ingested_at}))} cols={['score_id','score','priority','qualification_status','window_end']}/></Panel>}<div className="notice">Scores conditionnels et historiques : ne constituent pas une détection bancaire opérationnelle certifiée. </div></>;
 case 'network':return <><Kpi items={[["Fenêtres",p.window_count,'Pipeline'],['Observations insérées',p.total_inserted,'Compteur source'],['Fenêtres observées',l.features?.fully_observed_windows,'Diagnostic'],['Zéros autorisés',l.coverage_audit?.authorized_zero_count,'Audit']]}/><div className="split wide"><Panel title="Activité observée">{activity}</Panel><Panel title="Couverture"><Fields data={l.coverage_audit?.counts}/></Panel></div><Panel title="Sources"><Table rows={p.sources} cols={['source','records_in_windows','last_event_utc','container_running','read_usable','stable_overlap']}/></Panel><Panel title="Événements"><Table rows={p.events} cols={['utc','source','kind','http_status','health_check']}/></Panel></>;
 case 'incidents':return <>{s.soarKey&&<Panel title="Dossier Incident Manager"><SoarConsole call={request} initialSelection={s.soarKey} tick={d.reviewSummary?.assessed_utc}/></Panel>}{d.reviewSummary?.isolated_incidents?.length>0&&<Panel title="Incidents · Simulation isolée">
  {list(d.reviewSummary.isolated_incidents).map(r=><p key={r.incident_id}>
   <button className="secondary" onClick={()=>this.openSimulation(r.incident_id)}>{r.incident_id}</button> · {r.attack_type} · {r.service_id}</p>)}
 </Panel>}<Kpi items={[["Incidents",count(incidents),'Page chargée'],['Alertes',count(alerts),'Page chargée'],['Criticité élevée',Array.isArray(incidents)?incidents.filter(r=>['high','critical'].includes(r.severity)).length:null,'Page chargée']]}/><div className="split wide"><Panel title="Liste des incidents">{this.filters(incidents)}{incidentTable}<div className="actions"><button className="secondary" disabled={!s.offset} onClick={()=>this.pageMore(-100)}>Précédent</button><small>Offset {s.offset}</small><button className="secondary" disabled={count(incidents)!==100} onClick={()=>this.pageMore(100)}>Suivant</button></div></Panel><Panel title={selected?value(selected.incident_id):'Détail de l’incident'}>{selected?<><Badge x={selected.severity}/><Fields data={selected}/><h4>Évaluation persistée</h4><Fields data={detail.evaluation}/><h4>Chronologie et SOAR</h4><Fields data={detail.status}/>{selected&&<Decision key={selected.incident_id} call={request} id={selected.incident_id} status={detail.status} refresh={()=>this.pick(selected)}/>}{detail.status?.decision?.decision==="approved"&&<p>PCA · vérifier le service de secours. PRA · contrôler les sauvegardes et les objectifs RTO/RPO.</p>}</>:<Empty text="Sélectionnez un dossier pour consulter ses preuves."/>}</Panel></div></>;
 case 'grc':{const risks=list(c.risk_register);return <><Kpi items={[["Actifs",count(c.assets),'Catalogue simulé'],['Risques',count(c.risk_register),'Registre local'],['Services',count(c.services),'Catalogue'],['BIA',count(c.bia),'Objectifs hypothétiques']]}/><div className="split"><Panel title="Matrice de risque · P × I"><div className="matrix">{[5,4,3,2,1].flatMap(pr=>[1,2,3,4,5].map(im=><button title={`Probabilité ${pr}, impact ${im}`} key={`${pr}-${im}`} className={'risk r'+(pr*im>=16?4:pr*im>=11?3:pr*im>=6?2:1)} onClick={()=>this.setState({tab:'Registre',query:'',filter:'Toutes',selection:null})}>{pr*im}<small>{risks.filter(r=>Number(r.probability)===pr&&Number(r.impact)===im).length} risque(s)</small></button>))}</div></Panel><Panel title="Décisions OPA persistées"><select aria-label="Choisir incident" value={selected?.incident_id??''} onChange={e=>{const row=list(incidents).find(r=>r.incident_id===e.target.value);if(row)this.pick(row);else this.setState({selection:null,detail:null})}}><option value="">Choisir un incident</option>{list(incidents).map(r=><option key={r.incident_id}>{r.incident_id}</option>)}</select><Fields data={detail.evaluation?.opa_decision}/></Panel></div>{this.tabs(['Registre','BIA','Actifs','Services','Conformité'])}<Panel>{(!s.tab||s.tab==='Registre')?<Table rows={c.risk_register} cols={['risk_id','risk_name','probability','impact','risk_score','risk_level','existing_controls','risk_owner','treatment_strategy']}/>:s.tab==='BIA'?<Table rows={c.bia} cols={['service_id','name','criticality','rto_minutes','rpo_minutes']}/>:s.tab==='Actifs'?<Table rows={c.assets} cols={['asset_id','asset_name','service_id','availability']}/>:s.tab==='Services'?<Table rows={c.services} cols={['service_id','service_name','business_criticality']}/>:<Table rows={c.compliance_matrix} cols={Object.keys(list(c.compliance_matrix)[0]??{}).slice(0,8)}/>}</Panel></>}
 case 'soar':return <><SoarConsole call={request} initialSelection={s.soarKey} tick={d.reviewSummary?.assessed_utc}/>
 <Panel title="Dossiers SOAR de l’API principale">{incidentTable}
 {selected&&<><Fields data={detail.status}/><Decision key={selected.incident_id} call={request}
  id={selected.incident_id} status={detail.status} refresh={()=>this.pick(selected)}/></>}
 </Panel></>;
 case 'continuity':return <><Panel title="Objectifs métier BIA"><Table rows={c.bia} cols={['name','criticality','rto_minutes','rpo_minutes','recovery_objectives_hypothetical']}/></Panel><div className="split"><Panel title="Vos hypothèses de simulation"><form onSubmit={this.simulate} className="exercise">{([['rto_minutes','RTO cible (minutes)'],['detection_ai','Détection IA (s)'],['detection_rules','Détection conventionnelle (s)'],['phase_after_start','Interruption après début (s)'],['downstream','Préparation après détection (s)'],['recovery','Restauration (s)']] as [keyof typeof initialExercise,string][]).map(([k,label])=><label key={k}>{label}<input type="number" required min={k==='rto_minutes'?1:0} max={k==='rto_minutes'?10080:604800} value={s.exercise[k]} onChange={e=>this.setState({exercise:{...s.exercise,[k]:Number(e.target.value)},result:null})}/></label>)}<button>Lancer la simulation</button></form></Panel><Panel title="Résultats comparatifs">{s.result?<><div className="result-bars">{Object.entries(s.result.results??{}).map(([k,r]:[string,any])=><div key={k}><b>{k} · {value(r.indisponibilite_simulee_s/60)} min</b><div className="bar-track"><div style={{width:`${100*r.indisponibilite_simulee_s/Math.max(1,...Object.values(s.result?.results??{}).map((x:any)=>x.indisponibilite_simulee_s))}%`}}/></div><Badge x={r.rto_respecte_simulation?'RTO respecté (simulation)':'RTO dépassé (simulation)'}/></div>)}</div><Fields data={s.result.results}/></>:<Empty text="Calculez les deux scénarios à partir des hypothèses."/>}</Panel></div></>;
 case 'performance':case 'archives':return <><Kpi items={[["MTTD IA",science.timing?.paired_ai_mttd,'Secondes · historique'],['MTTD règles',science.timing?.paired_rule_mttd,'Secondes · historique'],['Gain moyen',science.timing?.mean_gain_seconds,'Secondes · historique'],['Réduction',pct(science.timing?.reduction),'Deux épisodes']]}/>{modelsPanel}<Panel title="Métriques et faux positifs par heure"><Table rows={models} cols={['model','precision','recall','f1','tp','fp','fn','tn','workload','mttd_seconds']}/></Panel><div className="split"><Panel title="Random Forest E0 · matrice de confusion"><Fields data={science.rf}/></Panel><Panel title="Épisodes historiques appariés"><Table rows={science.timing?.pairs} cols={['scenario','ai','baseline','gain','status']}/></Panel></div></>;
 case 'reports':{const rows=s.reportKind==='alert'?alerts:incidents;const r=s.report;return <><div className="split wide"><Panel title="Evidence Center"><div className="tabs">{(['incident','alert'] as const).map(k=><button className={s.reportKind===k?'active':''} key={k} onClick={()=>this.setState({reportKind:k,selection:null,report:null,query:'',filter:'Toutes',offset:0},()=>this.refresh())}>{k==='incident'?'Incidents':'Alertes SOC'}</button>)}</div>{this.filters(rows)}<Table rows={this.filtered(rows)} cols={[s.reportKind+'_id','severity','service_id','attack_type']} selected={selected} onPick={x=>this.setState({selection:x,report:null,message:''})}/><div className="actions"><button className="secondary" disabled={!s.offset} onClick={()=>this.pageMore(-100)}>Précédent</button><small>Offset {s.offset}</small><button className="secondary" disabled={count(rows)!==100} onClick={()=>this.pageMore(100)}>Suivant</button></div></Panel><Panel title="Aperçu et export">{selected?<><Fields data={selected}/><button onClick={this.loadReport}>Charger les preuves</button></>:<Empty text="Choisissez un dossier."/>}{r&&<><p>Instantané : {r.generated_at}</p><p>{list(r.sections).length} éléments de preuve · usage interne</p><button onClick={this.download}>Télécharger PDF (nouvelle lecture)</button><button className="secondary" onClick={()=>this.save(new Blob([JSON.stringify(r,null,2)],{type:'application/json'}),'RESILIX_Rapport.json')}>Exporter JSON de l’aperçu</button></>}</Panel></div>{r&&<><Panel title="Parcours documenté"><Table rows={r.steps} cols={['étape','état','preuve']}/></Panel><Panel title="Chronologie"><Table rows={r.dates} cols={['étape','date','source']}/></Panel><Panel title="Détails et limites">{list(r.sections).map((v,i)=><details key={i}><summary>{v.title}</summary><p>{v.source}</p><Fields data={v.data}/></details>)}{list(r.sources).length>0&&<Table rows={r.sources} cols={['source','état']}/>}<ul>{(r.notes??[]).map((v:string,i:number)=><li key={i}>{v}</li>)}</ul></Panel></>}</>}
 case 'services':return <><Kpi items={[["Conteneurs inventoriés",count(l.supervision?.containers),'Inventaire récent'],['Processus inventoriés',count(l.supervision?.processes),'Inventaire récent'],['Couverture',l.coverage,'Diagnostic']]}/><div className="split"><Panel title="Conteneurs Docker"><Table rows={l.supervision?.containers} cols={['service','state']}/></Panel><Panel title="Processus locaux"><Table rows={l.supervision?.processes} cols={['service','state','managed_console']}/></Panel></div><Panel title="Fraîcheur des rapports"><Table rows={Object.entries(l.health??{}).map(([service,v]:[string,any])=>({service,...v}))} cols={['service','availability','reported_state','generated_utc','age_seconds']}/></Panel><div className="actions">{[['Banque',8080],['Splunk',8000]].map(([label,port])=><a className="secondary" key={port} href={`http://127.0.0.1:${port}`} target="_blank" rel="noreferrer">{label} ↗</a>)}</div></>;
 case 'settings':return <Panel title="Préférences locales"><button className="secondary" onClick={this.switchTheme}>Changer de thème</button><p>Session locale, durée maximale 1 h.</p><button className="secondary" onClick={this.logout}>Déconnexion</button></Panel>;
 default:return <Empty/>;}}
 render(){const s=this.state;return <div className="studio" data-theme={s.theme}>{s.stage!=='app'?this.renderLanding():<div className="shell"><aside className="sidebar"><Brand/><span className="lab-label">LABORATOIRE · SIMULATION</span><nav>{nav.map(([p,t,i])=><button key={p} className={s.page===p?'active':''} onClick={()=>this.go(p)}><span>{i}</span>{t}</button>)}</nav><div className="sidebar-bottom"><a href={ST} target="_blank" rel="noreferrer">↗ Streamlit · secours</a><button onClick={this.logout}>Déconnexion</button></div></aside><main><header className="topbar"><span>RESILIX BANK <small> / Sunset Studio</small></span><div><button className="secondary" onClick={this.refresh} disabled={s.busy}>{s.busy?'Lecture…':'↻ Actualiser'}</button><button className="secondary" onClick={this.switchTheme}>{s.theme==='light'?'☾ Dark':'☀ Light'}</button><span className="avatar">RA</span></div></header><div className="content"><div className="page-banner"><div><span className="eyebrow">BANQUE & SERVICES FINANCIERS</span><h1>{titles[s.page][0]}</h1></div>{this.hero()}</div><div className="scope"><span>● Laboratoire local · lecture et simulation</span><span>{s.data.live?.generated_utc?`Instantané SOC : ${s.data.live.generated_utc}`:'SOC non confirmé'}</span></div>{Object.keys(s.errors).length>0&&<details className="notice"><summary>{Object.keys(s.errors).length} source(s) indisponible(s) — afficher les détails</summary><Fields data={s.errors}/></details>}{s.message&&<div className="notice" role="alert">{s.message}</div>}{this.renderPage()}<div hidden={s.page!=='workspaces'}>
 <Reviews openSoc={id=>{this.go('soc');this.setState({selection:{alert_id:id}})}} risks={list(s.data.catalog?.risk_register)} call={request} openSimulation={this.openSimulation} open={r=>{this.go('incidents');this.pick(r)}} rows={list(s.data.reviewSummary?.items)}
  selection={s.reviewKey} detail={s.data.reviewSummary?.selected?.id===s.reviewKey?s.data.reviewSummary.selected:null}
  overview={s.data.reviewSummary?.live} choose={id=>this.chooseReview(id)} visualize={this.visualizeEpisode} updated={this.applyReview} now={s.clock} unavailable={!!s.errors.reviews}/>
 </div><footer>RESILIX AI Studio · Valeurs absentes = non confirmées · Données historiques et simulation distinguées</footer></div></main></div>}</div>}}
