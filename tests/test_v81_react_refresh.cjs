const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const root = path.resolve(__dirname, '..');
const ts = require(path.join(root, 'frontend/node_modules/typescript'));

class Component {
  setState(change, after) {
    this.state = { ...this.state, ...(typeof change === 'function' ? change(this.state) : change) };
    after?.();
  }
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

function appWithFetch(fetch) {
  const tsx = fs.readFileSync(path.join(root, 'frontend/src/App.tsx'), 'utf8');
  const code = ts.transpileModule(tsx, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.React, esModuleInterop: true },
  }).outputText;
  const exports = {};
  vm.runInNewContext(code, {
    exports,
    require: name => name === 'react' ? {
      Component, createElement: (type, props, ...children) => ({type, props, children}),
    } : { reviewTechnical: (row, now) => Date.parse(row.timing?.freshness_expires_utc)<=now?'ARCHIVE':row.technical_status },
    fetch,
  });
  const app = new exports.default();
  app.mounted = true;
  app.state.stage = 'app';
  return Object.assign(app,{helpers:exports});
}

const response = data => ({ ok: true, json: async () => data });
const flush = () => new Promise(resolve => setImmediate(resolve));

test('an empty current RF batch leaves recorded experimental scores visible', () => {
  const { RandomForest } = appWithFetch(async () => response({})).helpers;
  const at = '2026-12-19T17:54:55Z';
  const view = RandomForest({
    live: {
      rf: {bank_experiment: {status:'NO_DATA_BEARING_FLOWS', scores:[]}},
      rf_experimental_archive: [{capture_end_utc:at, scored_utc:at, scores:[{label:'BENIGN',score:0.1}]}],
    },
    detections: [],
  });
  const [current, archive, persisted] = view.children;
  assert.equal(current.children[0].props.data.statut,'NO_DATA_BEARING_FLOWS');
  const row = archive.children[1].props.rows[0];
  assert.equal(row.inférence_utc,at);
  assert.equal(row.statut_qualification,'Expérimental · non qualifié');
  assert.equal(persisted.children[0].props.rows.length,0);
});

test('SOC snapshot updates before unrelated endpoints finish', async () => {
  const live = deferred();
  const other = deferred();
  let liveCalls = 0;
  const app = appWithFetch(url => {
    if (url.includes('/reviews?summary=true')) {
      liveCalls++;
      return live.promise;
    }
    return other.promise;
  });
  const refresh = app.refresh();
  await app.refresh();
  assert.equal(liveCalls, 1);
  live.resolve(response({ live:{v81_review:{status:'REVIEW_CANDIDATE'}},items:[],counts:{} }));
  await flush();
  assert.equal(app.state.busy, true);
  assert.equal(app.state.data.live.v81_review.status, 'REVIEW_CANDIDATE');
  other.resolve(response({}));
  await refresh;
  assert.equal(app.state.busy, false);
  assert.equal(app.state.data.live.v81_review.status, 'REVIEW_CANDIDATE');
});

test('failed SOC refresh clears the previously shown live snapshot', async () => {
  const app = appWithFetch(async () => { throw new Error('fixture unavailable'); });
  app.state.data.live = { v81_review: { status: 'REVIEW_CANDIDATE' } };
  await app.refreshLive();
  assert.equal(app.state.data.live, null);
  assert.equal(app.state.errors.reviews, 'fixture unavailable');
});

test('direct navigation selects the stable id and discards a prior response', async()=>{
  const first=deferred(), second=deferred();
  const id='a'.repeat(64);
  const app=appWithFetch(url=>url.endsWith(id)?second.promise:first.promise);
  const old=app.refreshLive();
  app.chooseReview(id,true);
  assert.equal(app.state.page,'workspaces');
  assert.equal(app.state.tab,'');
  second.resolve(response({items:[],counts:{open:1},selected:{id,status:'En investigation'}}));
  await flush();
  first.resolve(response({items:[],counts:{open:99}}));
  await old;
  assert.equal(app.state.reviewKey,id);
  assert.equal(app.state.data.reviewSummary.selected.status,'En investigation');
  assert.equal(app.state.data.reviewSummary.counts.open,1);
});

test('post response updates both list and global counters before revalidation',()=>{
  const pending=deferred();
  const id='b'.repeat(64), row={id,status:'À examiner'};
  const app=appWithFetch(()=>pending.promise);
  app.state.reviewKey=id;
  app.state.data.reviewSummary={items:[row],latest:row,selected:row,counts:{pending:501,investigating:0,open:501}};
  app.applyReview({...row,status:'En investigation'});
  const data=app.state.data.reviewSummary;
  assert.equal(data.counts.pending,500);
  assert.equal(data.counts.investigating,1);
  assert.equal(data.latest.status,data.selected.status);
});

test('freshness and graph data use timestamps and never synthesize a zero',()=>{
  const app=appWithFetch(async()=>response({}));
  const {dashboardCounts,v81Series,temporalRows}=app.helpers;
  const expires='2026-12-19T12:27:30Z';
  const sample={counts:{active:1,open:700,investigating:4},
    active:{technical_status:'ACTIVE',timing:{freshness_expires_utc:expires}}};
  assert.equal(dashboardCounts(sample,Date.parse(expires)+1,false).active,0);
  assert.equal(dashboardCounts(sample,Date.parse(expires)+1,false).open,700);
  assert.equal(dashboardCounts(sample,0,true).open,null);
  const first={window_end_utc:'2026-12-19T12:20:00Z',score:.5};
  const last={window_end_utc:'2026-12-19T12:23:00Z',score:.8};
  const result=temporalRows(v81Series({v81:{history:{scores:[last,first,{...first,window_end_utc:'invalid'}]},current_scores:[last]}}),'window_end_utc',['Historique','Récent']);
  assert.equal(result.length,2);
  assert.equal(result[1].t-result[0].t,180000);
  assert.equal(result[0].row.Historique,.5);
  assert.equal(result[1].row.Historique,undefined);
  assert.equal(result[1].row['Récent'],.8);
});

test('common UTC presets and proportional ticks work without fetching history',()=>{
  const app=appWithFetch(()=>{throw new Error('unexpected fetch')});
  const {timeRange,utcTicks,temporalRows,observationSeries}=app.helpers;
  const end=Date.parse('2026-12-19T13:15:00Z');
  assert.equal(app.state.chartMinutes,15);
  for (const minutes of [15,60,360,1440]) {
    app.selectHorizon(minutes);
    const range=app.chartRange({generated_utc:'2026-12-19T13:15:00Z'});
    assert.equal(range.end,end);
    assert.equal(range.end-range.start,minutes*60000);
    const ticks=utcTicks(range);
    assert.ok(ticks.length>=2 && ticks.every(t=>t>=range.start&&t<=range.end));
  }
  const observations=observationSeries([
    {start_utc:'2026-12-19T13:00:00Z',wazuh:0},
    {start_utc:'2026-12-19T13:02:00Z',wazuh:3},
    {start_utc:'2026-12-19T13:03:00',wazuh:9},
    {start_utc:'invalid',wazuh:9},
    {start_utc:'2026-12-19T13:04:00Z',wazuh:null},
  ],30);
  const data=temporalRows(observations,'window_end_utc',['wazuh'],timeRange(end,60,null));
  assert.equal(data.length,2);
  assert.equal(data[0].row.wazuh,0);
  assert.equal(data[1].t-data[0].t,120000);
  assert.equal(temporalRows(observations,'window_end_utc',['wazuh'],timeRange(end,1,null)).length,0);
});

test('episode zoom is fixed across navigation and ordinary refresh',async()=>{
  let requests=0;
  const app=appWithFetch(async()=>{requests++;return response({
    items:[],counts:{},live:{generated_utc:'2026-12-19T13:30:00Z'}
  })});
  const id='e'.repeat(64);
  const episode='2026-12-19T12:24:30Z';
  app.state.reviewKey=id;
  app.visualizeEpisode(id,episode);
  const selected=app.state.chartZoom;
  assert.equal((selected.start+selected.end)/2,Date.parse(episode));
  app.go('ai');
  assert.equal(app.state.reviewKey,id);
  assert.equal(app.state.chartZoom,selected);
  await app.refreshLive();
  assert.equal(requests,1);
  assert.equal(app.chartRange(app.state.data.live),selected);
  app.zoomAt(Date.parse(episode));
  assert.equal(app.state.chartZoom.end-app.state.chartZoom.start,450000);
  app.selectHorizon(15);
  assert.equal(app.state.chartZoom,null);
  assert.equal(app.state.chartEpisode,null);
  assert.equal(requests,1);
});

test('custom periods are interpreted in UTC and are bounded',()=>{
  const app=appWithFetch(()=>{throw new Error('unexpected fetch')});
  app.setCustomPeriod('2026-12-19T13:00','2026-12-19T14:00');
  assert.equal(app.state.chartZoom.start,Date.parse('2026-12-19T13:00:00Z'));
  assert.equal(app.state.chartZoom.end-app.state.chartZoom.start,3600000);
  const prior=app.state.chartZoom;
  app.setCustomPeriod('2026-12-18T13:00','2026-12-19T15:00');
  assert.equal(app.state.chartZoom,prior);
  assert.match(app.state.chartError,/24 heures/);
});
