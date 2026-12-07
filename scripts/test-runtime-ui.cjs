'use strict';
// Dependency-free behavior checks. Run: node scripts/test-runtime-ui.cjs
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor(id = '') {
    this.id = id; this.value = ''; this.checked = false; this.hidden = false;
    this.disabled = false; this.dataset = {}; this.style = {}; this.attributes = new Map();
    this.children = []; this.htmlWrites = 0; this.textContent = ''; this._html = '';
    const classes = new Set();
    this.classList = {
      add: name => classes.add(name), remove: name => classes.delete(name),
      contains: name => classes.has(name),
      toggle(name, value = !classes.has(name)) { if (value) classes.add(name); else classes.delete(name); },
    };
  }
  get innerHTML() { return this._html; }
  set innerHTML(value) { this._html = String(value); this.htmlWrites++; }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  removeAttribute(name) { this.attributes.delete(name); if(name==='href')this.href=''; }
  addEventListener() {}
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  focus() {}
  querySelectorAll() { return []; }
  querySelector() { return null; }
}
const elements = new Map();
const element = id => { if (!elements.has(id)) elements.set(id, new Element(id)); return elements.get(id); };
const names = ['overview','policies','subscriptions','dns','rules','blocking','traffic','settings','access','terminal','ads','about'];
const panes = names.map(name => { const e = new Element(); e.dataset.mhPane = name; e.hidden = name !== 'overview'; return e; });
const tabs = names.map(name => { const e = new Element(); e.dataset.mhTab = name; return e; });
const document = {
  hidden: false, activeElement: null, documentElement: new Element(), body: new Element(),
  getElementById: element, createElement: () => new Element(), addEventListener() {},
  querySelectorAll(selector) {
    if (selector === '[data-mh-pane]') return panes;
    if (selector === '[data-mh-tab]') return tabs;
    return [];
  },
  querySelector(selector) {
    const pane = /^\[data-mh-pane=["']?([^\]"']+)["']?\]$/.exec(selector);
    return pane ? panes.find(e => e.dataset.mhPane === pane[1]) : null;
  },
};
const runtime = {
  running: true, connection_count: 87,
  nodes: [{name:'HK example',node_type:'VLESS',provider:'Provider',alive:true,delay_ms:21}],
  groups: [{name:'PROXY',group_type:'Selector',selected:'HK example',members:['HK example']}],
  providers: [{name:'Provider',node_count:1,updated_at:'2026-12-06T00:00:00Z'}],
  connections: Array.from({length:30}, (_, i) => ({host:'host'+i+'.example',source:'192.0.2.1',destination:'192.0.2.2:443',rule:'MATCH',rule_payload:'',chains:['HK example']})),
  traffic: {upload:1000,download:2000},
};
const overview = {running:true,node_count:1,group_count:1,connection_count:87,connections:runtime.connections,traffic:runtime.traffic};
const requests = [];
const csrf = 'a'.repeat(64);
const operation = 'b'.repeat(32);
const pollPath = '/api/mihomo/operations?id=' + operation;
let asyncMode = '';
let polls = 0;
let lanSettingsResponse = null;
let releaseData = {ok:true,current_version:'1.0',latest_version:'1.1',update_available:true,release_url:'https://github.com/Havesten/meridian/releases/tag/v1.1',published_at:'2026-12-07T00:00:00Z',checked_at:1796601600};
let releaseStatus = 200;
let releaseWait = null;
function response(data, status = 200) {
  return {status,ok:status>=200&&status<300,json:async()=>structuredClone(data),clone:()=>response(data,status)};
}
// serde_json::Value objects use sorted keys, including nested settings.
function serdeOrdered(value) {
  if (Array.isArray(value)) return value.map(serdeOrdered);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, serdeOrdered(value[key])]));
}
async function fetch(url, options = {}) {
  requests.push({url,options});
  if (url === '/api/auth/status') return response({authenticated:false});
  if (url === '/api/session') return response({csrf});
  if (url === '/api/project/version') return response({ok:true,version:'1.0',repository_url:'https://github.com/Havesten/meridian'});
  if (url === '/api/project/releases/latest') { if(releaseWait)await releaseWait; return response(releaseData,releaseStatus); }
  if (url === '/api/mihomo/overview') return response({ok:true,runtime:overview});
  if (url === '/api/mihomo/runtime') return response({ok:true,runtime});
  if (url === '/api/mihomo/settings/patch' && asyncMode) return response({pending:true,operation_id:operation},202);
  if (url === '/api/mihomo/settings/patch' && lanSettingsResponse) {
    Object.assign(lanSettingsResponse.settings, JSON.parse(options.body));
    lanSettingsResponse.status.lan_interface = lanSettingsResponse.settings.lan_interface;
    return response(serdeOrdered(lanSettingsResponse));
  }
  if (url === pollPath) {
    polls++;
    if (polls === 1) return response({pending:true,operation_id:operation},202);
    return asyncMode === 'success' ? response({ok:true,result:'committed'}) : response({ok:false,error:'rolled back'},409);
  }
  throw new Error('Unexpected request: ' + url);
}
const context = vm.createContext({
  document, fetch, structuredClone, URL, console, Date,
  location: {replace() {},hostname:'unit.invalid',port:'9443'},
  window: {addEventListener() {},location:{origin:'https://unit.invalid:9443'}},
  localStorage: {getItem:()=>null,setItem() {}},
  setTimeout: callback => {queueMicrotask(callback); return 1;}, clearTimeout() {},
  setInterval:()=>1,clearInterval() {},
  openSecuritySettings() {},closeSecuritySettings() {},randomSecurityPath() {},saveSecuritySettings() {},
});
const root = path.resolve(__dirname,'..');
for (const file of ['mihomo-ui.js','dashboard.js']) {
  vm.runInContext(fs.readFileSync(path.join(root,'src',file),'utf8'), context, {filename:file});
}
const run = source => vm.runInContext(source, context);
const settle = async () => {for(let i=0;i<12;i++) await new Promise(setImmediate);};
const runtimeRequests = () => requests.filter(r => /^\/api\/mihomo\/(overview|runtime)$/.test(r.url));
const writes = () => Object.fromEntries(['mh-policy-list','mh-policy-candidates','mh-nodes','mh-provider-status','mh-connections','overview-connections'].map(id=>[id,element(id).htmlWrites]));

(async () => {
  await settle(); // Let automatic anonymous boot finish without bypassing auth.
  requests.length = 0;
  const beforeOverview = writes();
  run("showMihomoTab('overview')"); await settle();
  assert.deepEqual(runtimeRequests().map(r=>r.url), ['/api/mihomo/overview']);
  assert.equal(String(element('s-conns').textContent),'87','total is independent of the 30 detail rows');
  assert.equal(element('overview-connections').innerHTML.match(/<tr>/g).length,30);
  assert.equal(element('mh-nodes').htmlWrites,beforeOverview['mh-nodes']);
  assert.equal(element('mh-policy-list').htmlWrites,beforeOverview['mh-policy-list']);
  assert.equal(element('mh-provider-status').htmlWrites,beforeOverview['mh-provider-status']);
  assert.equal(element('mh-connections').htmlWrites,beforeOverview['mh-connections'],'overview must not touch hidden policy connection table');
  const unchanged = element('overview-connections').htmlWrites;
  await run('loadMihomoRuntime()');
  assert.equal(element('overview-connections').htmlWrites,unchanged,'unchanged connection data must not rebuild DOM');
  console.log('PASS overview: lightweight endpoint, real total >30, bounded details, hidden panels and unchanged DOM untouched');

  requests.length = 0;
  overview.node_count = null; overview.group_count = null;
  await run('loadMihomoRuntime()'); await settle();
  assert.deepEqual(runtimeRequests().map(r=>r.url), ['/api/mihomo/overview','/api/mihomo/runtime'],'missing topology is initialized with one full query');
  assert.equal(element('mh-node-count').textContent,'订阅节点 · 1');
  overview.node_count = 1; overview.group_count = 1;
  requests.length = 0;
  await run('loadMihomoRuntime()');
  assert.deepEqual(runtimeRequests().map(r=>r.url), ['/api/mihomo/overview'],'known topology returns to lightweight polling');
  run('acceptMihomoRuntime({running:false,node_count:null,group_count:null,connection_count:0,connections:[],traffic:{}},true)');
  assert.equal(element('mh-node-count').textContent,'订阅节点 · 0');
  assert.equal(element('mh-group-count').textContent,'策略组 · 0');
  console.log('PASS topology initialization and stopped-core counts');

  requests.length = 0;
  const beforePolicies = writes();
  run("showMihomoTab('policies')"); await settle();
  assert.deepEqual(runtimeRequests().map(r=>r.url), ['/api/mihomo/runtime']);
  assert(element('mh-policy-list').innerHTML.includes('PROXY'));
  assert.equal(element('mh-nodes').htmlWrites,beforePolicies['mh-nodes']);
  assert.equal(element('mh-provider-status').htmlWrites,beforePolicies['mh-provider-status']);
  assert.equal(element('mh-connections').innerHTML.match(/<tr>/g).length,30,'policy connection table is populated on first visit');
  assert.equal(element('overview-connections').htmlWrites,beforePolicies['overview-connections'],'policy refresh must not touch hidden overview table');
  runtime.connections = [{...runtime.connections[0],host:'new-policy-connection.example'}];
  await run('loadMihomoRuntime()');
  assert(element('mh-connections').innerHTML.includes('new-policy-connection.example'),'visible policy table updates when connection data changes');
  assert.equal(element('overview-connections').htmlWrites,beforePolicies['overview-connections']);
  const policyWrites = element('mh-policy-list').htmlWrites;
  await run('loadMihomoRuntime()');
  assert.equal(element('mh-policy-list').htmlWrites,policyWrites,'unchanged policy data must not rebuild DOM');
  requests.length = 0;
  run("showMihomoTab('subscriptions')"); await settle();
  assert.deepEqual(runtimeRequests().map(r=>r.url), ['/api/mihomo/runtime']);
  assert(element('mh-nodes').innerHTML.includes('HK example'));
  assert(element('mh-provider-status').innerHTML.includes('Provider'));
  assert.equal(element('mh-policy-list').htmlWrites,policyWrites);
  console.log('PASS policy/subscription tabs: full endpoint and only visible sections rendered');

  for (const tab of ['dns','settings','rules']) {
    requests.length = 0;
    const before = writes();
    run('showMihomoTab('+JSON.stringify(tab)+')'); await settle();
    await run('loadMihomoRuntime()');
    assert.equal(runtimeRequests().length,0,tab+' must not poll runtime');
    assert.deepEqual(writes(),before,tab+' must not rebuild hidden runtime panels');
  }
  document.hidden = true;
  run("mhCurrentTab='overview'"); requests.length = 0;
  await run('loadMihomoRuntime()');
  assert.equal(runtimeRequests().length,0,'background tab must not poll');
  document.hidden = false;
  console.log('PASS non-runtime tabs and background document: no runtime requests or hidden rendering');

  requests.length = 0;
  run("showMihomoTab('about')"); await settle();
  assert.equal(panes.find(p=>p.dataset.mhPane==='about').hidden,false);
  assert.equal(element('page-title').textContent,'关于');
  assert.equal(element('page-save').hidden,true);
  assert.equal(element('project-version').textContent,'1.0');
  assert.equal(element('project-footer-version').textContent,'1.0');
  assert.deepEqual(requests.map(r=>r.url),['/api/project/version'],'opening About only requests the local version');
  run("showMihomoTab('overview')"); await settle();
  run("showMihomoTab('about')"); await settle();
  assert.equal(requests.filter(r=>r.url==='/api/project/version').length,1,'local version is cached');
  assert.equal(requests.filter(r=>r.url==='/api/project/releases/latest').length,0,'navigation must not check GitHub releases');
  requests.length = 0;
  let finishRelease;
  releaseWait = new Promise(resolve=>{finishRelease=resolve;});
  const firstCheck = run('checkProjectUpdates()'); await settle();
  assert.equal(element('project-check-updates').disabled,true);
  await run('checkProjectUpdates()');
  assert.equal(requests.length,1,'concurrent update checks are deduplicated');
  finishRelease(); await firstCheck; releaseWait=null;
  assert.equal(requests[0].url,'/api/project/releases/latest');
  assert.equal(requests[0].options.credentials,'same-origin');
  assert.equal(element('project-update-status').textContent,'新版本 1.1 已发布。');
  assert.equal(element('project-release-link').href,releaseData.release_url);
  assert.equal(element('project-release-link').hidden,false);
  assert.equal(element('project-check-updates').disabled,false);
  releaseData={...releaseData,latest_version:'1.0',update_available:false};
  await run('checkProjectUpdates()');
  assert(element('project-update-status').textContent.includes('无需更新'));
  releaseData={...releaseData,latest_version:null,no_release:true,release_url:null};
  await run('checkProjectUpdates()');
  assert.equal(element('project-update-status').textContent,'暂无发布版本。');
  assert.equal(element('project-release-link').hidden,true);
  releaseData={ok:true,current_version:'1.0',latest_version:'<img src=x onerror=alert(1)>',update_available:true,release_url:'https://example.invalid/releases/tag/v2'};
  await run('checkProjectUpdates()');
  assert.equal(element('project-update-status').htmlWrites,0,'release text is never interpreted as HTML');
  assert.equal(element('project-release-link').hidden,true,'release links must remain inside the official GitHub repository');
  releaseStatus=503; releaseData={ok:false,error:'GitHub 暂不可用'};
  await run('checkProjectUpdates()');
  assert.equal(element('project-update-status').textContent,'GitHub 暂不可用');
  assert.equal(element('project-check-updates').disabled,false);
  assert.equal(requests.some(r=>!r.url.startsWith('/api/')),false,'the browser only uses authenticated local APIs');
  const html=fs.readFileSync(path.join(root,'src/ui.html'),'utf8');
  assert.match(html,/<button[^>]*data-mh-tab="about"/);
  const footer=html.slice(html.indexOf('<footer class="project-footer">'),html.indexOf('</footer>'));
  assert(footer.includes('<a href="https://github.com/Havesten/meridian" target="_blank" rel="noopener noreferrer">'));
  assert.match(html,/<a id="project-release-link"[^>]*rel="noopener noreferrer"[^>]*hidden>/);
  console.log('PASS About: local version, manual-only release check, deduplication, release/no-release/error states, safe text and links');

  assert.equal(run("sameMihomoSettingValue({dns:{a:1,b:[1,{a:true,b:null}]}},{dns:{b:[1,{b:null,a:true}],a:1}})"),true,'nested object key order must not change equality');
  assert.equal(run("sameMihomoSettingValue({members:['first','second']},{members:['second','first']})"),false,'array order remains significant');
  assert.equal(run("sameMihomoSettingValue([1,2],{0:1,1:2})"),false,'arrays differ from numeric-keyed objects');
  assert.equal(run("sameMihomoSettingValue({enabled:false},{enabled:0})"),false,'primitive values retain their types');
  assert.equal(run("sameMihomoSettingValue({value:null},{value:{}})"),false,'null remains distinct from an object');
  const comparisonInput = {b:{y:2,x:1},a:[{d:4,c:3}]}, comparisonBefore=JSON.stringify(comparisonInput);
  context.comparisonInput=comparisonInput;
  assert.equal(run("sameMihomoSettingValue(comparisonInput,{a:[{c:3,d:4}],b:{x:1,y:2}})"),true);
  assert.equal(JSON.stringify(comparisonInput),comparisonBefore,'comparison must not reorder or mutate configuration');
  console.log('PASS settings equality: recursive object order independence, array order sensitivity, original values preserved');

  const settingsFixture = serdeOrdered({
    binary_path:'/unit/mihomo',data_dir:'/unit/data',enabled:true,redirect_enabled:false,lan_interface:'br-lan',
    mixed_port:2335,redir_port:12346,dns_port:15354,proxy_groups:[],imported_proxy_groups:[],proxy_providers:[],rule_providers:[],
    default_policy:'PROXY',quanx_config_url:'',quanx_auto_update:false,quanx_update_interval_hours:24,download_proxy:'',
    daily_restart_enabled:true,daily_restart_time:'04:00',geo_auto_update:true,geo_update_interval_hours:24,route_cn_direct:true,
    dns:{enhanced_mode:'redir-host',respect_rules:false,nameserver:['1.1.1.1'],default_nameserver:['1.1.1.1'],proxy_server_nameserver:['1.1.1.1'],fallback:[]},
    blocking:{enabled:false,entries:[]}
  });
  context.settingsFixture = settingsFixture;
  run("mhCurrentTab='settings'; renderMihomoSettings(settingsFixture); mhSavedSettings=structuredClone(settingsFixture)");
  // The minimal DOM stub does not apply a selected option from innerHTML.
  element('mh-default-policy').value=settingsFixture.default_policy;
  assert.notEqual(run('JSON.stringify(readMihomoSettings().dns)'),JSON.stringify(settingsFixture.dns),'fixture must model the actual serde response key order');
  requests.length=0;
  assert.equal(await run('saveMihomoSettings(true)'),true);
  assert.equal(requests.length,0,'unchanged sorted backend settings must not submit DNS or fetch a token');
  assert.equal(element('mh-lan-interface').value,'br-lan');
  assert.equal(run('readMihomoSettings().lan_interface'),'br-lan');
  run("renderMihomoStatus({running:true,lan_interface:'br-lan',available_lan_interfaces:['eth0.1','lo','br-lan','eth0','eth0','bad;iface','-bad','eth0:1','1234567890123456','<img src=x>']})");
  assert.deepEqual(element('mh-lan-interfaces').children.map(option=>option.value),['br-lan','eth0','eth0.1']);
  assert(element('mh-routing-state').textContent.includes('br-lan'));
  element('mh-lan-interface').value='eth0.1';
  run("renderMihomoStatus({running:true,lan_interface:'br-lan',available_lan_interfaces:['br-lan','eth1']})");
  assert.equal(element('mh-lan-interface').value,'eth0.1','status refresh must preserve unsaved interface edits');
  assert.deepEqual(element('mh-lan-interfaces').children.map(option=>option.value),['br-lan','eth1']);
  lanSettingsResponse={ok:true,settings:structuredClone(run('mhSavedSettings')),status:{running:true,binary_found:true,lan_interface:'br-lan',available_lan_interfaces:['br-lan','eth0.1']}};
  element('mh-lan-interface').value=' eth0.1 ';
  requests.length=0;
  assert.equal(await run('saveMihomoSettings(true)'),true);
  const lanMutation=requests.find(request=>request.url==='/api/mihomo/settings/patch');
  assert.deepEqual(JSON.parse(lanMutation.options.body),{lan_interface:'eth0.1'},'interface changes use the existing partial-settings transaction');
  assert.equal(element('mh-lan-interface').value,'eth0.1');
  assert.equal(run('mhSavedSettings.lan_interface'),'eth0.1');
  requests.length=0;
  assert.equal(await run('saveMihomoSettings(true)'),true);
  assert.equal(requests.length,0,'unchanged interface must not create a settings transaction');
  for(const invalid of ['','lo','.','..','-lan','.lan','eth0:1','eth0;reboot','1234567890123456']){
    element('mh-lan-interface').value=invalid; requests.length=0;
    assert.equal(await run('saveMihomoSettings(true)'),false,'invalid interface must not save: '+invalid);
    assert.equal(requests.length,0,'invalid interface must not send HTTP requests');
  }
  lanSettingsResponse=null;
  assert.match(html,/<input id="mh-lan-interface"[^>]*list="mh-lan-interfaces"[^>]*maxlength="15"/);
  assert(html.includes('<datalist id="mh-lan-interfaces"></datalist>'));
  console.log('PASS LAN interface: safe candidates, current status, unsaved edits preserved, partial save roundtrip and invalid names blocked');

  run("renderMihomoSettings({binary_path:'/unit/mihomo',data_dir:'/unit/data',enabled:true,mixed_port:2335,redir_port:12346,dns_port:15354,proxy_groups:[],proxy_providers:[],rule_providers:[],dns:{},blocking:{enabled:false,entries:[]}}); mhSavedSettings=structuredClone(readMihomoSettings())");
  assert.equal(element('mh-lan-interface').value,'');
  assert.equal(run("Object.hasOwn(readMihomoSettings(),'lan_interface')"),false,'legacy responses omit an unknown interface instead of inventing a default');
  run('renderMihomoStatus({running:false})');
  assert.equal(element('mh-lan-interface').value,'','legacy status must not assign an interface');
  requests.length = 0;
  assert.equal(await run('saveMihomoSettings(true)'),true);
  assert.equal(requests.length,0,'unchanged settings must not POST or fetch a token');
  console.log('PASS legacy and unchanged settings: missing interface is compatible and unchanged save produces no HTTP request');

  run("managementToken=''");
  asyncMode = 'success'; polls = 0; requests.length = 0;
  const completed = await run("apiFetch('/api/mihomo/settings/patch',{method:'POST',body:JSON.stringify({enabled:true})})");
  assert.equal(completed.status,200);
  assert.deepEqual(await completed.json(),{ok:true,result:'committed'});
  assert.deepEqual(requests.map(r=>r.url),['/api/session','/api/mihomo/settings/patch',pollPath,pollPath]);
  const mutation = requests[1];
  assert.equal(mutation.options.headers['X-Management-Token'],csrf);
  assert.equal(mutation.options.credentials,'same-origin');
  assert.equal(mutation.options.body,JSON.stringify({enabled:true}));
  assert.equal(requests.filter(r=>r.options.method==='POST').length,1,'polling must never resubmit a mutation');
  for (const request of requests.slice(2)) {
    assert.equal(request.options.credentials,'same-origin');
    assert.equal(request.options.method,undefined,'operation polling uses GET');
  }
  asyncMode = 'failure'; polls = 0; requests.length = 0;
  const failed = await run("apiFetch('/api/mihomo/settings/patch',{method:'POST'})");
  assert.equal(failed.status,409);
  assert.deepEqual(await failed.json(),{ok:false,error:'rolled back'});
  assert.equal(requests.filter(r=>r.options.method==='POST').length,1);
  console.log('PASS async operations: authenticated initial POST, same-origin GET polling, final success/failure preserved, no duplicate mutation');
})().catch(error => {console.error(error);process.exitCode=1;});
