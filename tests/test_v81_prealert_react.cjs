const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const root = path.resolve(__dirname, '..');
const ts = require(path.join(root, 'frontend/node_modules/typescript'));
const code = ts.transpileModule(fs.readFileSync(path.join(root, 'frontend/src/Actions.tsx'), 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.React, esModuleInterop: true },
}).outputText;
const key = 'a'.repeat(64);
const row = { id:key,date:'2026-12-19T03:30:30Z',score:.91,threshold:.822,service:'SVC',
  status:'En investigation',technical_status:'ARCHIVE',actions:['note','close'],history:[],revision:1 };
function setup(initial, call=async()=>{}) {
  let index=0, refs=0;
  const [rows,selection,detail,...state]=initial;
  const props={rows,selection,detail,call,open(){},choose(id){props.selection=id},
    updated(row){props.detail=row},now:Date.parse('2026-12-19T03:40:00Z')};
  const exports={};
  const React={
    useState(value) {
      const position=index++;
      if (!(position in state)) state[position]=value;
      return [state[position], next=>{state[position]=typeof next==='function'?next(state[position]):next}];
    },
    useEffect(){},
    useRef(current){return {current}},
    createElement(type,props,...children){return {type,props:props||{},children}},
  };
  vm.runInNewContext(code,{exports,require:()=>React,crypto:{randomUUID:()=> 'fixture-request-id'}});
  return {state,props,technical:exports.reviewTechnical,context:exports.investigationContext,render(){index=0;refs=0;return exports.Reviews(props)}};
}
test('dossier context is restricted to the trigger window and preserves unavailable sources',()=>{
  const {context}=setup([[row],key,row]);
  const detail={timing:{window_end_utc:'2026-12-19T17:55:00Z'}};
  const event={utc:'2026-12-19T17:54:45Z',source:'wazuh'};
  const batch={capture_start_utc:'2026-12-19T17:54:25Z',capture_end_utc:'2026-12-19T17:54:55Z',
    scored_utc:'2026-12-19T17:55:01Z'};
  const matched=context(detail,{pipeline:{events:[event,{utc:'2026-12-19T17:55:00Z'}]},
    rf_experimental_archive:[batch,{capture_start_utc:'2026-12-19T17:55:00Z',capture_end_utc:'2026-12-19T17:55:30Z'}]});
  assert.equal(matched.events.length,1);
  assert.equal(matched.batches[0],batch);
  assert.equal(matched.batches.length,1);
  assert.equal(context(detail,{}).batches,null);
});
function all(tree,tag) {
  if (Array.isArray(tree)) return tree.flatMap(x=>all(x,tag));
  if (!tree||typeof tree!=='object')return [];
  return [...(tree.type===tag?[tree]:[]),...all(tree.children,tag)];
}
test('archived dossier retains its draft and selection after a refresh',()=>{
  const app=setup([[row],key,row,'all','','',false,'note','Brouillon analyste']);
  assert.equal(all(app.render(),'textarea')[0].props.value,'Brouillon analyste');
  app.props.rows=[{...row,status:'Signal confirmé'}];
  app.props.detail={...row,revision:2};
  assert.equal(app.props.selection,key);
  assert.equal(all(app.render(),'textarea')[0].props.value,'Brouillon analyste');
});
test('server-disallowed actions are absent for a closed dossier',()=>{
  const app=setup([[row],key,{...row,status:'Clôturé',actions:[],action_blocker:'Dossier clôturé'}]);
  assert.equal(all(app.render(),'textarea').length,0);
  assert.match(JSON.stringify(app.render()),/Dossier clôturé/);
});
test('successful action applies the returned status without clearing selection',async()=>{
  const app=setup([[row],key,row,'all','','',false,'close','Analyse terminée'],
    async (route,body)=>{
      assert.equal(route,'reviews/'+key);
      assert.equal(body.revision,1);
      assert.equal(body.action,'close');
      return {...row,status:'Clôturé',actions:[],revision:2};
    });
  const form=all(app.render(),'form').find(node=>node.props.className?.split(' ').includes('business'));
  await form.props.onSubmit({preventDefault(){}});
  assert.equal(app.props.selection,key);
  assert.equal(app.props.detail.status,'Clôturé');
  assert.equal(app.state[5],'');
});


test('evaluation and approval restriction are visible in the selected dossier',()=>{
  const detail={...row,actions:['evaluate'],operational_blocker:'SOAR interdit',
    evaluations:[{timestamp:'2026-12-19T03:31:00Z',result:{opa_decision:{
      recommended_action:'request_analyst_review',human_approval_required:true,
    }}}]};
  const html=JSON.stringify(setup([[row],key,detail]).render());
  assert.match(html,/Évaluer GRC/);
  assert.match(html,/Approbation humaine requise/);
  assert.match(html,/SOAR interdit/);
});

test('an active score with missing deadline is not presented as active',()=>{
  const app=setup([[row],key,row]);
  assert.equal(app.technical({technical_status:'ACTIVE',timing:{}},Date.now()),'BLOCKED');
});

test('qualification provenance is shown and no unsafe approval button is offered',()=>{
  const detail={...row,actions:['qualify'],operational_blocker:'Isolation indisponible',
    qualification:{actor:'analyste-fixture',qualification:{attack_type:'DDoS',evidence_note:'Référence audit'}}};
  const output=JSON.stringify(setup([[row],key,detail,'all','','',false,'qualify']).render());
  assert.match(output,/analyste-fixture/);
  assert.match(output,/Référence audit/);
  assert.match(output,/Type du registre GRC/);
  assert.match(output,/Isolation indisponible/);
  assert.doesNotMatch(output,/Approuver et créer un incident simulé/);
});
