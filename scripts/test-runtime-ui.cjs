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
    this.children = []; this.htmlWrites = 0; this.textContent = ''; this._html = ''; this.listeners = {};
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
  addEventListener(type, listener) { (this.listeners[type] ??= []).push(listener); }
  dispatch(type) { for (const listener of this.listeners[type] ?? []) listener({target:this}); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  focus() {}
  select() { this.selected=true; }
  querySelectorAll() { return []; }
  querySelector(selector) { if(selector==='tbody')return this.body||null; return null; }
  closest(selector) { return selector==='[data-mh-pane]'?this.pane||null:null; }
}
const elements = new Map();
const element = id => { if (!elements.has(id)) elements.set(id, new Element(id)); return elements.get(id); };
const names = ['overview','policies','subscriptions','dns','rules','blocking','traffic','settings','access','terminal','ads','about'];
const panes = names.map(name => { const e = new Element(); e.dataset.mhPane = name; e.hidden = name !== 'overview'; return e; });
const tabs = names.map(name => { const e = new Element(); e.dataset.mhTab = name; return e; });
const connectionDetails = Object.fromEntries(['overview','policies'].map(name=>{const detail=new Element();detail.open=false;detail.pane=panes.find(p=>p.dataset.mhPane===name);detail.body=element(name==='overview'?'overview-connections':'mh-connections');return [name,detail];}));
const document = {
  hidden: false, activeElement: null, documentElement: new Element(), body: new Element(),
  getElementById: element, createElement: () => new Element(), addEventListener() {},
  querySelectorAll(selector) {
    if (selector === '[data-mh-pane]') return panes;
    if (selector === '[data-mh-tab]') return tabs;
    if (selector === '[data-connections]') return Object.values(connectionDetails);
    if (selector === '[data-connections] tbody') return Object.values(connectionDetails).map(detail=>detail.body);
    return [];
  },
  querySelector(selector) {
    const connectionPane = /^\[data-mh-pane=["']?(overview|policies)["']?\] details(?:\.mh-details)?\[data-connections\]$/.exec(selector);
    if(connectionPane)return connectionDetails[connectionPane[1]];
    const pane = /^\[data-mh-pane=["']?([^\]"']+)["']?\]$/.exec(selector);
    return pane ? panes.find(e => e.dataset.mhPane === pane[1]) : null;
  },
};
const runtime = {
  running: true, connection_count: 87,
  nodes: [{name:'HK example',node_type:'VLESS',provider:'Provider',alive:true,delay_ms:21}],
  groups: [{name:'PROXY',group_type:'Selector',selected:'HK example',members:['HK example']}],
  providers: [{name:'Provider',node_count:1,updated_at:'2026-12-06T00:00:00Z'}],
  connections: [],
  traffic: {upload:1000,download:2000},
};
let connectionRows = Array.from({length:30}, (_, i) => ({host:'host'+i+'.example',source:'192.0.2.1',destination:'192.0.2.2:443',rule:'MATCH',rule_payload:'',chains:['HK example']}));
const overview = {running:true,node_count:1,group_count:1,connection_count:87,connections:[],traffic:runtime.traffic};
const requests = [];
const csrf = 'a'.repeat(64);
const operation = 'b'.repeat(32);
const pollPath = '/api/mihomo/operations?id=' + operation;
let asyncMode = '';
let polls = 0;
let lanSettingsResponse = null;
let saveWait = null;
let fetchHook = null;
let releaseData = {ok:true,current_version:'1.1',latest_version:'1.2',update_available:true,download_available:true,asset_name:'meridian-aarch64',download_size:6000000,transport:'proxy',release_url:'https://github.com/Havesten/meridian/releases/tag/v1.2',published_at:'2026-12-07T00:00:00Z',checked_at:1796601600};
let releaseStatus = 200;
let releaseWait = null;
function response(data, status = 200) {
  return {status,ok:status>=200&&status<300,json:async()=>structuredClone(data),text:async()=>JSON.stringify(data),clone:()=>response(data,status)};
}
// serde_json::Value objects use sorted keys, including nested settings.
function serdeOrdered(value) {
  if (Array.isArray(value)) return value.map(serdeOrdered);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, serdeOrdered(value[key])]));
}
async function fetch(url, options = {}) {
  requests.push({url,options});
  if(fetchHook){const intercepted=await fetchHook(url,options);if(intercepted!==undefined)return intercepted;}
  if (url === '/api/auth/status') return response({authenticated:false});
  if (url === '/api/session') return response({csrf});
  if (url === '/api/project/version') return response({ok:true,version:'1.1',repository_url:'https://github.com/Havesten/meridian'});
  if (url.startsWith('/api/project/releases/latest?proxy=')) { if(releaseWait)await releaseWait; return response(releaseData,releaseStatus); }
  if (url === '/api/mihomo/overview') return response({ok:true,runtime:overview});
  if (url === '/api/mihomo/runtime') return response({ok:true,runtime});
  if (url === '/api/mihomo/connections') return response({ok:true,runtime:{running:true,connections:connectionRows}});
  if (url === '/api/mihomo/settings/patch' && asyncMode) return response({pending:true,operation_id:operation},202);
  if (url === '/api/mihomo/settings/patch' && lanSettingsResponse) {
    if(saveWait)await saveWait;
    Object.assign(lanSettingsResponse.settings, JSON.parse(options.body));
    lanSettingsResponse.status.lan_interface = lanSettingsResponse.settings.lan_interface;
    lanSettingsResponse.status.quanx_enabled = lanSettingsResponse.settings.quanx_enabled;
    return response(serdeOrdered(lanSettingsResponse));
  }
  if (url === pollPath) {
    polls++;
    if (polls === 1) return response({pending:true,operation_id:operation},202);
    return asyncMode === 'success' ? response({ok:true,result:'committed'}) : response({ok:false,error:'rolled back'},409);
  }
  throw new Error('Unexpected request: ' + url);
}
let timerSerial=0;const pendingTimeouts=new Map(),sessionValues=new Map();
const context = vm.createContext({
  document, fetch, structuredClone, URL, console, Date, AbortController, Response, crypto:require('node:crypto').webcrypto, btoa, Uint8Array,
  navigator:{clipboard:{writeText:async text=>{context.copiedText=text;}}},
  location: {replace() {},hostname:'unit.invalid',port:'9443'},
  window: {addEventListener() {},location:{origin:'https://unit.invalid:9443'}},
  localStorage: {getItem:()=>null,setItem() {}},
  sessionStorage:{getItem:key=>sessionValues.get(key)||null,setItem:(key,value)=>sessionValues.set(key,value),removeItem:key=>sessionValues.delete(key)},
  setTimeout: (callback,delay) => {const id=++timerSerial;if(delay>=10000)pendingTimeouts.set(id,callback);else queueMicrotask(callback);return id;}, clearTimeout:id=>pendingTimeouts.delete(id),
  setInterval:()=>1,clearInterval() {},
  openSecuritySettings() {},closeSecuritySettings() {},randomSecurityPath() {},saveSecuritySettings() {},
});
const root = path.resolve(__dirname,'..');
vm.runInContext('let componentLoading=null,componentBusy=false,componentUncertain=false,componentReadFailed=false;',context);
for (const file of ['mihomo-ui.js','dashboard.js']) {
  vm.runInContext(fs.readFileSync(path.join(root,'src',file),'utf8'), context, {filename:file});
}
const run = source => vm.runInContext(source, context);
const settle = async () => {for(let i=0;i<12;i++) await new Promise(setImmediate);};
const runtimeRequests = () => requests.filter(r => /^\/api\/mihomo\/(overview|runtime)$/.test(r.url));
const connectionRequests = () => requests.filter(r=>r.url==='/api/mihomo/connections');
const writes = () => Object.fromEntries(['mh-policy-list','mh-policy-candidates','mh-nodes','mh-provider-status','mh-connections','overview-connections'].map(id=>[id,element(id).htmlWrites]));
const toggleConnections = (tab,open) => {connectionDetails[tab].open=open;connectionDetails[tab].dispatch('toggle');};

(async () => {
  await settle(); // Let automatic anonymous boot finish without bypassing auth.
  assert.equal(run('formatMemoryCompact(318*1024)'),'318 MiB');
  assert.equal(run('formatMemoryCompact(1024*1024)'),'1 GiB');
  assert.equal(run('formatSampleCoverage(3600+120)'),'1 小时 2 分钟');
  fetchHook=async url=>url==='/api/status'?response({sys_cpu_realtime_percent:12.3,sys_cpu_average_24h:8.4,sys_cpu_coverage_secs:60,sys_mem_percent:42,sys_mem_used_kb:1024,sys_mem_total_kb:2048,rss_kb:512,uptime_secs:10,is_default_password:false,sys_temperature_celsius:45.4,sys_temperature_label:'SoC 温度',sys_temperature_source:'proc_tempsensor',mihomo:null}):undefined;
  await run('refresh(true)');
  assert.equal(element('s-temperature-card').hidden,false,'temperature status remains visible when a reading exists');
  assert.equal(element('s-temperature-label').textContent,'SoC 温度');
  assert.equal(element('s-temperature').textContent,'45 °C');
  assert.equal(element('s-temperature-source').textContent,'来源：厂商温度接口');
  fetchHook=async url=>url==='/api/status'?response({sys_cpu_realtime_percent:12.3,sys_cpu_average_24h:8.4,sys_cpu_coverage_secs:60,sys_mem_percent:42,sys_mem_used_kb:1024,sys_mem_total_kb:2048,rss_kb:512,uptime_secs:10,is_default_password:false,sys_temperature_celsius:null,sys_temperature_label:null,sys_temperature_source:null,mihomo:null}):undefined;
  await run('refresh(true)');
  assert.equal(element('s-temperature-card').hidden,false,'temperature status remains visible when no backend is available');
  assert.equal(element('s-temperature').textContent,'未检测到');
  assert.equal(element('s-temperature-label').textContent,'温度');
  const temperatureMarkup=fs.readFileSync(path.join(root,'src/ui.html'),'utf8');
  assert.match(temperatureMarkup,/<div class="temperature-reading" id="s-temperature-card"><span id="s-temperature-label">温度<\/span><strong id="s-temperature">未检测到<\/strong><small class="sub temperature-source" id="s-temperature-source"><\/small><\/div>/);
  fetchHook=null;
  console.log('PASS temperature status: reading label/source and unavailable fallback stay visible');
  requests.length = 0;
  const beforeOverview = writes();
  run("showMihomoTab('overview')"); await settle();
  assert.deepEqual(runtimeRequests().map(r=>r.url), ['/api/mihomo/overview']);
  assert.equal(String(element('s-conns').textContent),'87','total is independent of the 30 detail rows');
  assert.equal(connectionRequests().length,0,'collapsed overview does not request connection details');
  assert.equal(element('overview-connections').innerHTML.includes('host0.example'),false);
  toggleConnections('overview',true);await settle();
  const overviewRows=(element('overview-connections').innerHTML.match(/<tr>/g)||[]);
  assert.equal(overviewRows.length,30,'expanded overview should render details; requests='+JSON.stringify(connectionRequests())+' html='+element('overview-connections').innerHTML);
  assert.equal(connectionRequests().length,1,'expanding overview loads details on demand');
  assert.equal(element('mh-nodes').htmlWrites,beforeOverview['mh-nodes']);
  assert.equal(element('mh-policy-list').htmlWrites,beforeOverview['mh-policy-list']);
  assert.equal(element('mh-provider-status').htmlWrites,beforeOverview['mh-provider-status']);
  assert.equal(element('mh-connections').htmlWrites,beforeOverview['mh-connections'],'overview must not touch hidden policy connection table');
  const unchanged = element('overview-connections').htmlWrites;
  await run('loadMihomoRuntime()');
  assert.equal(element('overview-connections').htmlWrites,unchanged,'summary polling leaves loaded detail rows untouched');
  console.log('PASS overview: lightweight endpoint, collapsed details stay unloaded, expansion fetches on demand');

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
  assert.equal(connectionRequests().length,0,'collapsed policy details are not fetched on tab visit');
  toggleConnections('policies',true);await settle();
  assert.equal(element('mh-connections').innerHTML.match(/<tr>/g).length,30,'expanding policy details loads rows');
  assert.equal(connectionRequests().length,1);
  assert.equal(element('overview-connections').htmlWrites,beforePolicies['overview-connections'],'policy refresh must not touch hidden overview table');
  connectionRows = [{...connectionRows[0],host:'new-policy-connection.example'}];
  await run('loadMihomoConnections()');
  assert(element('mh-connections').innerHTML.includes('new-policy-connection.example'),'visible policy table updates when connection data changes');
  assert.equal(element('overview-connections').htmlWrites,beforePolicies['overview-connections']);
  let releaseDetails,connectionSignal;
  fetchHook=async(url,options)=>url==='/api/mihomo/connections'?new Promise(resolve=>{connectionSignal=options.signal;releaseDetails=resolve;}):undefined;
  const pendingDetails=run('loadMihomoConnections()');await settle();
  toggleConnections('policies',false);
  assert.equal(connectionSignal.aborted,true,'collapsing details aborts the in-flight request');
  releaseDetails(response({ok:true,runtime:{running:true,connections:[{host:'stale.example',source:'192.0.2.1',rule:'MATCH',chains:[]}]}}));
  await pendingDetails;fetchHook=null;
  assert.equal(element('mh-connections').innerHTML.includes('stale.example'),false,'a late response cannot repopulate collapsed details');
  const policyWrites = element('mh-policy-list').htmlWrites;
  await run('loadMihomoRuntime()');
  assert.equal(element('mh-policy-list').htmlWrites,policyWrites,'unchanged policy data must not rebuild DOM');
  requests.length = 0;
  run("showMihomoTab('subscriptions')"); await settle();
  assert.deepEqual(runtimeRequests().map(r=>r.url), ['/api/mihomo/runtime']);
  assert(element('mh-nodes').innerHTML.includes('HK example'));
  assert(element('mh-provider-status').innerHTML.includes('Provider'));
  assert.equal(element('mh-policy-list').htmlWrites,policyWrites);
  console.log('PASS policy/subscription tabs: connection details load only when expanded and hidden sections remain untouched');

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

  element('project-update-proxy').checked=true;
  requests.length = 0;
  run("showMihomoTab('about')"); await settle();
  assert.equal(panes.find(p=>p.dataset.mhPane==='about').hidden,false);
  assert.equal(element('page-title').textContent,'关于');
  assert.equal(element('page-save').hidden,true);
  assert.equal(element('project-version').textContent,'1.1');
  assert.equal(element('project-footer-version').textContent,'1.1');
  assert.deepEqual(requests.map(r=>r.url),['/api/project/version'],'opening About only requests the local version');
  run("showMihomoTab('overview')"); await settle();
  run("showMihomoTab('about')"); await settle();
  assert.equal(requests.filter(r=>r.url==='/api/project/version').length,1,'local version is cached');
  assert.equal(requests.filter(r=>r.url.startsWith('/api/project/releases/latest')).length,0,'navigation must not check GitHub releases');
  requests.length = 0;
  let finishRelease;
  releaseWait = new Promise(resolve=>{finishRelease=resolve;});
  const firstCheck = run('checkProjectUpdates()'); await settle();
  assert.equal(element('project-check-updates').disabled,true);
  await run('checkProjectUpdates()');
  assert.equal(requests.length,1,'concurrent update checks are deduplicated');
  finishRelease(); await firstCheck; releaseWait=null;
  assert.equal(requests[0].url,'/api/project/releases/latest?proxy=true');
  assert.equal(requests[0].options.credentials,'same-origin');
  assert.equal(element('project-update-status').textContent,'新版本 1.2 已发布。');
  assert.equal(element('project-download-update').hidden,false);
  assert.equal(element('project-release-link').href,releaseData.release_url);
  assert.equal(element('project-release-link').hidden,false);
  assert.equal(element('project-check-updates').disabled,false);
  releaseData={...releaseData,latest_version:'1.1',update_available:false};
  await run('checkProjectUpdates()');
  assert(element('project-update-status').textContent.includes('无需更新'));
  assert.equal(element('project-download-update').hidden,true);
  releaseData={...releaseData,latest_version:null,no_release:true,release_url:null};
  await run('checkProjectUpdates()');
  assert.equal(element('project-update-status').textContent,'暂无正式版本。');
  assert.equal(element('project-release-link').hidden,true);
  assert.equal(element('project-download-update').hidden,true);
  releaseData={ok:true,current_version:'1.1',latest_version:'<img src=x onerror=alert(1)>',update_available:true,release_url:'https://example.invalid/releases/tag/v2'};
  await run('checkProjectUpdates()');
  assert.equal(element('project-update-status').htmlWrites,0,'release text is never interpreted as HTML');
  assert.equal(element('project-release-link').hidden,true,'release links must remain inside the official GitHub repository');
  releaseStatus=503; releaseData={ok:false,error:'GitHub 暂不可用'};
  await run('checkProjectUpdates()');
  assert.equal(element('project-update-status').textContent,'GitHub 暂不可用');
  assert.equal(element('project-check-updates').disabled,false);
  assert.equal(element('project-download-update').hidden,true);
  assert.equal(requests.some(r=>!r.url.startsWith('/api/')),false,'the browser only uses authenticated local APIs');
  const html=fs.readFileSync(path.join(root,'src/ui.html'),'utf8');
  assert.match(html,/<button[^>]*data-mh-tab="about"/);
  const footer=html.slice(html.indexOf('<footer class="project-footer">'),html.indexOf('</footer>'));
  assert(footer.includes('<a href="https://github.com/Havesten/meridian" target="_blank" rel="noopener noreferrer">'));
  assert.match(html,/<a id="project-release-link"[^>]*rel="noopener noreferrer"[^>]*hidden>/);
  assert.match(html,/<input id="project-update-proxy"[^>]*checked>/);
  console.log('PASS About: local version, manual-only release check, deduplication, release/no-release/error states, safe text and links');

  releaseStatus=200;releaseData={ok:true,current_version:'1.1',latest_version:'1.2',update_available:true,download_available:false,asset_name:null,transport:'direct',release_url:'https://github.com/Havesten/meridian/releases/tag/v1.2'};
  element('project-update-proxy').checked=false;run('projectProxyChanged()');requests.length=0;await run('checkProjectUpdates()');
  assert.equal(requests[0].url,'/api/project/releases/latest?proxy=false');assert.equal(element('project-download-update').hidden,true);assert.match(element('project-update-status').textContent,/暂无兼容更新文件/);
  const beforeUnavailableDownload=requests.length;await run('downloadProjectUpdate()');assert.equal(requests.length,beforeUnavailableDownload,'no compatible asset cannot start a download');
  releaseData={...releaseData,download_available:true,asset_name:'meridian-aarch64',download_size:6000000};await run('checkProjectUpdates()');assert.equal(element('project-download-update').hidden,false);
  element('project-update-proxy').checked=true;run('projectProxyChanged()');assert.equal(element('project-download-update').hidden,true,'changing transport invalidates the previous check');assert.equal(element('project-release-link').hidden,true);
  releaseWait=new Promise(resolve=>{finishRelease=resolve;});const staleCheck=run('checkProjectUpdates()');await settle();element('project-update-proxy').checked=false;run('projectProxyChanged()');finishRelease();await staleCheck;releaseWait=null;
  assert.equal(element('project-download-update').hidden,true,'a stale response cannot restore the old transport result');assert.match(element('project-update-status').textContent,/重新检查/);
  console.log('PASS release transport: explicit proxy choice, compatible-asset gating, changed selection and stale response invalidation');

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
    default_policy:'PROXY',quanx_enabled:true,quanx_config_url:'',quanx_auto_update:false,quanx_update_interval_hours:24,download_proxy:'',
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
  element('mh-lan-interface').value='eth1';requests.length=0;
  let finishSave;saveWait=new Promise(resolve=>{finishSave=resolve;});
  const saving=run('saveMihomoSettings(true)');await settle();
  const concurrent=run('saveMihomoSettings(true)');
  assert.equal(requests.filter(request=>request.url==='/api/mihomo/settings/patch').length,1,'concurrent saves share one mutation');
  element('mh-lan-interface').value='br-lan';
  finishSave();await saving;await concurrent;saveWait=null;
  assert.equal(run('mhSavedSettings.lan_interface'),'eth1','saved baseline follows the submitted value');
  assert.equal(element('mh-lan-interface').value,'br-lan','edits made while saving remain in the draft');
  assert.match(element('settings-save-state').textContent,/仍待保存/);
  requests.length=0;await run('saveMihomoSettings(true)');
  assert.deepEqual(JSON.parse(requests.find(request=>request.url==='/api/mihomo/settings/patch').options.body),{lan_interface:'br-lan'});
  element('mh-quanx-active').checked=false;run('updateQuanxControls()');requests.length=0;
  assert.equal(await run('saveMihomoSettings(true)'),true);
  assert.deepEqual(JSON.parse(requests.find(request=>request.url==='/api/mihomo/settings/patch').options.body),{quanx_enabled:false});
  assert.equal(element('mh-quanx-update').disabled,true);assert.equal(element('mh-quanx-enabled').disabled,true);
  requests.length=0;await run('updateQuanxRules()');assert.equal(requests.length,0,'disabled QX must not save or import');
  assert.match(element('mh-quanx-status').textContent,/已关闭/);
  element('mh-quanx-active').checked=true;run('updateQuanxControls()');await run('saveMihomoSettings(true)');
  assert.equal(element('mh-quanx-enabled').disabled,false);
  const proxyFixture=serdeOrdered({...settingsFixture,download_proxy:'',download_proxy_configured:true});
  context.proxyFixture=proxyFixture;
  run('renderMihomoSettings(proxyFixture)');
  element('mh-default-policy').value=proxyFixture.default_policy;
  assert.equal(element('mh-download-proxy').value,'','configured proxy secret must not be returned to the form');
  assert.equal(element('mh-download-proxy').placeholder,'已配置，留空保留');
  assert.equal(element('mh-clear-download-proxy-label').hidden,false);
  const proxyBaseline=run('readMihomoSettings()');
  assert.equal(Object.hasOwn(proxyBaseline,'download_proxy'),false,'blank proxy input must preserve the stored value');
  assert.equal(Object.hasOwn(proxyBaseline,'download_proxy_configured'),false,'read-only proxy state must not be copied into writable settings');
  proxyBaseline.download_proxy_configured=true;context.proxyBaseline=proxyBaseline;
  assert.deepEqual(JSON.parse(JSON.stringify(run('mihomoSettingsPatch(readMihomoSettings(),proxyBaseline)'))),{},'an unrelated unchanged save must not clear or resend the proxy');
  element('mh-mixed-port').value='2444';
  assert.deepEqual(JSON.parse(JSON.stringify(run('mihomoSettingsPatch(readMihomoSettings(),proxyBaseline)'))),{mixed_port:2444},'saving another field must omit blank proxy and read-only configured state');
  element('mh-mixed-port').value=String(settingsFixture.mixed_port);
  element('mh-download-proxy').value='http://127.0.0.1:2335';
  assert.deepEqual(JSON.parse(JSON.stringify(run('mihomoSettingsPatch(readMihomoSettings(),proxyBaseline)'))),{download_proxy:'http://127.0.0.1:2335'},'new proxy value must be submitted');
  element('mh-clear-download-proxy').checked=true;
  const clearProxyDraft=run('readMihomoSettings()');context.clearProxyDraft=clearProxyDraft;
  assert.equal(Object.hasOwn(clearProxyDraft,'download_proxy'),false,'explicit clear must not submit a competing new value');
  assert.equal(clearProxyDraft.clear_download_proxy,true);
  assert.deepEqual(JSON.parse(JSON.stringify(run('mihomoSettingsPatch(clearProxyDraft,proxyBaseline)'))),{clear_download_proxy:true},'clearing requires the explicit clear flag');
  run('renderMihomoSettings(settingsFixture); mhSavedSettings=structuredClone(settingsFixture)');
  element('mh-default-policy').value=settingsFixture.default_policy;
  console.log('PASS download proxy: configured value stays masked, blank preserves, other edits omit it, new value submits, explicit clear is isolated');
  console.log('PASS saving and QX: duplicate saves prevented, newer drafts retained, independent switch preserves configuration and disables import');
  lanSettingsResponse=null;
  assert.match(html,/<input id="mh-lan-interface"[^>]*list="mh-lan-interfaces"[^>]*maxlength="15"/);
  assert(html.includes('<datalist id="mh-lan-interfaces"></datalist>'));
  console.log('PASS LAN interface: safe candidates, current status, unsaved edits preserved, partial save roundtrip and invalid names blocked');

  run("renderMihomoSettings({binary_path:'/unit/mihomo',data_dir:'/unit/data',enabled:true,mixed_port:2335,redir_port:12346,dns_port:15354,proxy_groups:[],proxy_providers:[],rule_providers:[],dns:{},blocking:{enabled:false,entries:[]}}); mhSavedSettings=structuredClone(readMihomoSettings())");
  assert.equal(element('mh-lan-interface').value,'');
  assert.equal(element('mh-quanx-active').checked,true,'legacy QX settings default to enabled');
  assert.equal(run("Object.hasOwn(readMihomoSettings(),'quanx_enabled')"),false,'legacy QX responses do not create an unchanged patch');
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

  asyncMode='success';polls=0;requests.length=0;
  fetchHook=async url=>{if(url===pollPath)throw new Error('synthetic disconnect');};
  await assert.rejects(run("apiFetch('/api/mihomo/settings/patch',{method:'POST',body:JSON.stringify({enabled:true})})"),/连接中断/);
  const remembered=JSON.parse(sessionValues.get('meridian.operations.v1'));
  assert.equal(remembered.length,1);assert.deepEqual(Object.keys(remembered[0]).sort(),['createdAt','id','kind']);
  assert.equal(remembered[0].id,operation);assert.equal(remembered[0].kind,'settings');
  run('pendingOperations.clear();restoreOperationRecords()');
  fetchHook=null;requests.length=0;await run('resumeManagementOperations()');
  assert.equal(requests.filter(request=>request.options.method==='POST').length,0,'restoring an operation never resends the original mutation');
  assert.equal(run('pendingOperations.size'),0);assert.deepEqual(JSON.parse(sessionValues.get('meridian.operations.v1')),[]);
  assert.match(element('operation-status').textContent,/已完成/);
  assert.equal(pendingTimeouts.size,0,'GET timeout timers are released after responses');
  console.log('PASS operation recovery: session-only identifiers, transport failure retains accepted job, reload restoration polls without duplicate POST');

  fetchHook=async(url,options)=>{if(url==='/api/unit-hang')return new Promise((resolve,reject)=>options.signal.addEventListener('abort',()=>reject(new Error('aborted')),{once:true}));};
  const hanging=run("apiFetch('/api/unit-hang')");await settle();
  assert.equal(pendingTimeouts.size,1);[...pendingTimeouts.values()][0]();
  await assert.rejects(hanging,/请求超时/);
  assert.equal(run("readRetryReady('/api/unit-hang')"),false);
  assert.equal(run("readHealth.get('/api/unit-hang').failures"),1);
  assert.equal(pendingTimeouts.size,0);
  fetchHook=async url=>url==='/api/unit-hang'?response({ok:true}):undefined;
  await run("apiFetch('/api/unit-hang')");assert.equal(run("readRetryReady('/api/unit-hang')"),true);
  assert.equal(run("readHealth.get('/api/unit-hang').failures"),0);
  assert.match(run("staleReadMessage('/api/unit-hang')"),/当前显示/);
  fetchHook=null;
  console.log('PASS GET reliability: bounded reads abort on timeout, backoff resets after recovery, old-data message and timer cleanup');

  fetchHook=async(url,options)=>url==='/api/unit-body-hang'?{...response({}),text:()=>new Promise((resolve,reject)=>options.signal.addEventListener('abort',()=>reject(new Error('aborted')),{once:true}))}:undefined;
  const bodyHang=run("apiFetch('/api/unit-body-hang')");await settle();[...pendingTimeouts.values()][0]();await assert.rejects(bodyHang,/请求超时/);assert.equal(pendingTimeouts.size,0);
  let finishPostBody;fetchHook=async(url,options)=>url==='/api/unit-post'?{...response({ok:true}),text:()=>new Promise((resolve,reject)=>{finishPostBody=()=>resolve(JSON.stringify({ok:true}));options.signal.addEventListener('abort',()=>reject(new Error('aborted')),{once:true});})}:undefined;
  const slowPost=run("apiFetch('/api/unit-post',{method:'POST'})");await settle();assert.equal(pendingTimeouts.size,1,'write operations have a bounded browser cancellation timer');[...pendingTimeouts.values()][0]();await assert.rejects(slowPost,/请求超时.*待确认/);assert.equal(requests.filter(r=>r.options.method==='POST').length,1,'a timed out write is never retried');
  fetchHook=async url=>url==='/api/unit-post'?response({ok:true}):undefined;await run("apiFetch('/api/unit-post',{method:'POST'})");assert.equal(requests.filter(r=>r.options.method==='POST').length,2);
  fetchHook=null;console.log('PASS request boundaries: GET and POST response bodies are bounded, timed out writes remain non-retried and require a later manual request');

  context.fullTopology={...structuredClone(runtime),topology_version:'core-a:topology-1',topology_unchanged:false,node_count:1,group_count:1};
  run("mhCurrentTab='subscriptions';acceptMihomoRuntime(fullTopology)");requests.length=0;
  fetchHook=async url=>url==='/api/mihomo/runtime?topology_version=core-a%3Atopology-1'?response({ok:true,runtime:{running:true,topology_version:'core-a:topology-1',topology_unchanged:true,node_count:1,group_count:1,connection_count:99,connections:[],traffic:{upload:3,download:4}}}):undefined;
  const oldTopologyWrites=element('mh-nodes').htmlWrites;await run('loadMihomoRuntime(true)');
  assert.equal(requests[0].url,'/api/mihomo/runtime?topology_version=core-a%3Atopology-1');assert.equal(run('mhRuntime.nodes[0].name'),'HK example');assert.equal(run('mhRuntime.connection_count'),99);assert.equal(element('mh-nodes').htmlWrites,oldTopologyWrites,'conditional updates do not rebuild the node list');
  fetchHook=async url=>url.startsWith('/api/mihomo/runtime?')?response({ok:true,runtime:{...structuredClone(runtime),running:false,nodes:[],providers:[],groups:[],topology_version:'stopped',topology_unchanged:false,node_count:0,group_count:0}}):undefined;
  await run('loadMihomoRuntime(true)');assert.equal(run('mhRuntime.nodes.length'),0);assert.equal(run('mhRuntime.groups.length'),0);fetchHook=null;
  console.log('PASS conditional topology: version sent, arrays retained with dynamic counters, stopped core clears cached topology');

  run("renderMihomoStatus({running:true,last_error:'core failure'});renderMihomoStatus({running:true,last_error:''})");assert.equal(element('mihomo-error').textContent,'');
  run("renderMihomoStatus({running:true,last_error:'core failure'});element('mihomo-error').textContent='local save failure';renderMihomoStatus({running:true,last_error:''})");assert.equal(element('mihomo-error').textContent,'local save failure');
  fetchHook=async url=>url==='/api/mihomo/settings/patch'?response({ok:true,result_omitted:true,refresh_required:true}):url==='/api/mihomo'?response({ok:true,settings:settingsFixture,status:{running:true}}):undefined;requests.length=0;
  const recovered=await run("apiFetch('/api/mihomo/settings/patch',{method:'POST',body:JSON.stringify({enabled:true})})");const hydrated=await recovered.json();assert.equal(hydrated.settings.lan_interface,'br-lan');assert.equal(hydrated.result_omitted,true);assert.deepEqual(requests.map(r=>r.url),['/api/mihomo/settings/patch','/api/mihomo']);
  run("pendingOperations.set('cccccccccccccccccccccccccccccccc',{id:'cccccccccccccccccccccccccccccccc',kind:'settings',createdAt:Date.now()})");
  fetchHook=async url=>url.includes('operations?id=cccc')?response({ok:false,error:'temporary'},503):undefined;await assert.rejects(run("waitManagementOperation('cccccccccccccccccccccccccccccccc')"),/暂无法获取/);assert.equal(run('pendingOperations.size'),1,'server read failure preserves the accepted operation ID');run('clearPendingOperations()');fetchHook=null;
  console.log('PASS operation results: omitted output triggers GET refresh, transient polling failures retain IDs, core recovery preserves local errors');

  const providers=[{name:"Rules ' one",kind:'extra',enabled:true,rule_count:42,updated_at:'2026-12-01T00:00:00Z',error:'',refreshable:true},{name:'disabled',kind:'ad',enabled:false,rule_count:7,error:'',refreshable:false}];
  fetchHook=async(url,options)=>url==='/api/rules/providers'?response({ok:true,providers,error:''}):url==='/api/rules/providers/refresh'?response({ok:true,providers:[{...providers[0],rule_count:43}],error:''}):url==='/api/rules/inspect'?response({ok:true,mode:'configuration',domain:JSON.parse(options.body).domain,matches:[{rule:'DOMAIN-SUFFIX,example.com',policy:'<script>safe text</script>',source:'extra',index:4,unresolved_before:true}],skipped_count:2,complete:false,note:'未执行 DNS 查询'}):undefined;
  requests.length=0;await run('loadRuleProviders()');assert.equal(element('rule-source-list').children.length,2);const refreshButton=element('rule-source-list').children[0].children[1];assert.equal(refreshButton.dataset.command,'refreshRuleSource(this.dataset.name)');assert.equal(refreshButton.dataset.name,providers[0].name);assert.equal(element('rule-source-list').children[1].children[1].disabled,true);
  context.sourceName=providers[0].name;await run('refreshRuleSource(sourceName)');assert.deepEqual(JSON.parse(requests.find(r=>r.url==='/api/rules/providers/refresh').options.body),{name:providers[0].name});
  element('rule-inspect-domain').value='https://example.com/path';const beforeInspect=requests.length;await run('inspectDomainRules()');assert.equal(requests.length,beforeInspect);
  element('rule-inspect-domain').value='example.com';await run('inspectDomainRules()');assert.equal(element('rule-inspect-results').children[0].children[0].textContent,'<script>safe text</script>');assert.equal(element('rule-inspect-results').children[0].children[0].htmlWrites,0);assert.match(element('rule-inspect-status').textContent,/未确定/);assert.match(element('rule-inspect-status').textContent,/未执行 DNS/);fetchHook=null;
  console.log('PASS rule tools: independent source state and authenticated refresh, safe names, domain-only configuration inference with limits');

  const diagnosticText='Meridian 1.1\nLAN capture active\nNo identifiers';
  fetchHook=async url=>url==='/api/diagnostics'?response({ok:true,report:{version:'1.1',architecture:'aarch64',uptime_secs:120,processes:{manager:{rss_kb:2048,cpu_percent:1.2},core:null},core:{version:'unit',compact_summary:true,rule_inspection:true},lan:{interface:'br-lan',state:'up',ipv4_configured:true},capture:{configured:true,active:true,scope:'IPv4 TCP、DNS；UDP/443 拒绝'},memory:{available_kb:100000},tls:{configured:true,days_remaining:30},checks:[{name:'core',ok:true,detail:'ready'}]},text:diagnosticText}):undefined;
  requests.length=0;await run('loadDiagnostics()');assert.deepEqual(requests.map(r=>r.url),['/api/diagnostics']);assert.equal(element('diagnostics-report').value,diagnosticText);assert.equal(element('diagnostics-result').hidden,false);await run('copyDiagnostics()');assert.equal(context.copiedText,diagnosticText);fetchHook=null;
  console.log('PASS diagnostics: explicit authenticated read, allowlisted response display and plain-text copying');

  const updateBytes=new Uint8Array(400000);updateBytes.set([0x7f,69,76,70]);const updateHash=require('node:crypto').createHash('sha256').update(updateBytes).digest('hex');
  const updateId='d'.repeat(32),candidate={id:updateId,name:'meridian-aarch64',size:updateBytes.length,sha256:updateHash,architecture:'aarch64',version:'1.1',validated:true};let updateOffset=0;
  fetchHook=async(url,options)=>{if(url==='/api/project/update/status')return response({ok:true,supported:true,phase:'idle',can_rollback:true});if(url==='/api/project/update/begin'){const body=JSON.parse(options.body);assert.equal(body.sha256,updateHash);assert.equal(body.size,400000);updateOffset=0;return response({ok:true,id:updateId,offset:0,chunk_size:196608});}if(url==='/api/project/update/chunk'){const body=JSON.parse(options.body),bytes=Buffer.from(body.data_base64,'base64');assert.equal(body.offset,updateOffset);assert(bytes.length<=196608);updateOffset+=bytes.length;return response({ok:true,offset:updateOffset});}if(url==='/api/project/update/validate')return response({ok:true,candidate});if(url==='/api/project/update/install'||url==='/api/project/update/rollback')return response({ok:true,phase:'scheduled'});};
  await run('loadPackageUpdate()');assert.equal(element('package-update-file').disabled,false);element('package-update-file').files=[{name:candidate.name,size:updateBytes.length,arrayBuffer:async()=>updateBytes.buffer}];element('package-update-sha256').value='0'.repeat(64);requests.length=0;await run('uploadPackageUpdate()');assert.equal(requests.length,0,'hash mismatch must stop before any upload');assert.match(element('package-update-status').textContent,/不一致/);
  element('package-update-sha256').value=updateHash;await run('uploadPackageUpdate()');assert.equal(updateOffset,400000);assert.equal(requests.filter(r=>r.url==='/api/project/update/chunk').length,3);assert.equal(element('package-update-install').disabled,false);assert.equal(element('package-update-candidate').children.length,5);
  context.window.confirm=()=>false;await run('installPackageUpdate()');assert.equal(requests.filter(r=>r.url==='/api/project/update/install').length,0);context.window.confirm=()=>true;await run('installPackageUpdate()');assert.match(element('package-update-status').textContent,/已安排/);assert.match(element('package-update-status').textContent,/确认结果/);assert.equal(element('package-update-install').disabled,true);assert.equal(element('package-update-file').disabled,true);
  run("renderPackageUpdate({ok:true,supported:true,phase:'idle',can_rollback:true,candidate:{id:'dddddddddddddddddddddddddddddddd',validated:true}})");assert.equal(element('package-update-install').disabled,false,'validated candidate survives a status refresh');await run('rollbackPackageUpdate()');assert.equal(requests.filter(r=>r.url==='/api/project/update/rollback').length,1);
  run("renderPackageUpdate({ok:true,supported:true,phase:'idle',can_rollback:true,candidate:{id:'dddddddddddddddddddddddddddddddd',validated:true}})");fetchHook=async url=>{if(url==='/api/project/update/install')throw new Error('synthetic disconnect');};requests.length=0;await run('installPackageUpdate()');assert.match(element('package-update-status').textContent,/勿重复提交/);assert.equal(element('package-update-install').disabled,true);assert.equal(element('package-update-upload').disabled,true);await run('installPackageUpdate()');assert.equal(requests.length,1,'uncertain install cannot be submitted again before a status read');
  run("renderPackageUpdate({ok:true,supported:false,reason:'not integrated',phase:'unavailable',can_rollback:false})");requests.length=0;await run('uploadPackageUpdate()');await run('installPackageUpdate()');assert.equal(requests.length,0);assert.equal(element('package-update-file').disabled,true);fetchHook=null;
  console.log('PASS package update: support gating, local SHA-256 mismatch blocks writes, 192 KiB sequential chunks, validation, explicit scheduled install/rollback');

  const downloadedCandidate={...candidate,version:'1.2'};const downloadJob='e'.repeat(32),downloadPoll='/api/mihomo/operations?id='+downloadJob;
  element('project-update-proxy').checked=true;run('projectProxyChanged()');releaseData={ok:true,current_version:'1.1',latest_version:'1.2',update_available:true,download_available:true,asset_name:'meridian-aarch64',download_size:400000,transport:'proxy'};await run('checkProjectUpdates()');
  run('updatePackageState=null;updatePackageUncertain=false');
  fetchHook=async(url,options)=>url==='/api/project/update/status'?response({ok:true,supported:true,phase:'idle',can_rollback:true}):url==='/api/project/update/download'?response({ok:true,candidate:downloadedCandidate}):url==='/api/project/update/install'?response({ok:true,phase:'scheduled'}):undefined;
  requests.length=0;await run('downloadProjectUpdate()');
  assert.deepEqual(requests.map(r=>r.url),['/api/project/update/status','/api/project/update/download']);assert.deepEqual(JSON.parse(requests[1].options.body),{proxy:true});assert.equal(requests[1].options.headers['X-Management-Token'],csrf);
  assert.equal(run('updateCandidate.version'),'1.2');assert.equal(element('package-update-install').disabled,false);assert.equal(element('package-update-candidate').children.length,5);assert.match(element('package-update-status').textContent,/核对版本/);
  assert.equal(requests.filter(r=>r.url.endsWith('/install')).length,0,'download never installs automatically');
  context.window.confirm=()=>false;await run('installPackageUpdate()');assert.equal(requests.filter(r=>r.url.endsWith('/install')).length,0);context.window.confirm=()=>true;await run('installPackageUpdate()');assert.equal(requests.filter(r=>r.url.endsWith('/install')).length,1,'downloaded candidates still require explicit install confirmation');
  run("renderPackageUpdate({ok:true,supported:true,phase:'idle',can_rollback:true})");
  let finishDownload;let downloadPolls=0;fetchHook=async(url,options)=>{if(url==='/api/project/update/download')return new Promise(resolve=>{finishDownload=()=>resolve(response({ok:true,pending:true,operation_id:downloadJob},202));});if(url===downloadPoll){downloadPolls++;return downloadPolls===1?response({ok:true,pending:true,operation_id:downloadJob},202):response({ok:true,candidate:downloadedCandidate});}};
  requests.length=0;const downloading=run('downloadProjectUpdate()');await settle();assert.equal(element('package-update-upload').disabled,true);assert.equal(element('package-update-file').disabled,true);assert.equal(element('project-update-proxy').disabled,true);
  await run('downloadProjectUpdate()');await run('uploadPackageUpdate()');await run('installPackageUpdate()');await run('checkProjectUpdates()');assert.equal(requests.length,1,'download, upload, install and checks are mutually exclusive while a download writes');
  finishDownload();await downloading;assert.equal(downloadPolls,2);assert.equal(requests.filter(r=>r.options.method==='POST').length,1);assert.equal(element('package-update-install').disabled,false);
  fetchHook=async url=>{if(url==='/api/project/update/download')throw new Error('synthetic disconnect');};requests.length=0;await run('downloadProjectUpdate()');await run('downloadProjectUpdate()');assert.equal(requests.length,1,'a disconnected download POST is never repeated');assert.match(element('package-update-status').textContent,/勿重复提交/);
  run("renderPackageUpdate({ok:true,supported:true,phase:'idle',can_rollback:true,downloading:true})");assert.equal(element('package-update-upload').disabled,true);assert.equal(element('project-download-update').disabled,true);assert.equal(element('package-update-refresh').disabled,false,'remote download state can always be re-read');
  run("renderPackageUpdate({ok:true,supported:true,phase:'idle',can_rollback:true,downloading:false})");
  fetchHook=async url=>url==='/api/project/update/download'?response({ok:false,error:'download unavailable'},502):undefined;requests.length=0;await run('downloadProjectUpdate()');await run('downloadProjectUpdate()');assert.equal(requests.length,1);assert.match(element('package-update-status').textContent,/download unavailable/);
  run("renderPackageUpdate({ok:true,supported:true,phase:'idle',can_rollback:true})");
  fetchHook=async url=>{if(url==='/api/project/update/download')return response({ok:true,pending:true,operation_id:downloadJob},202);if(url===downloadPoll)throw new Error('synthetic polling disconnect');};requests.length=0;await run('downloadProjectUpdate()');
  const savedDownload=JSON.parse(sessionValues.get('meridian.operations.v1'));assert.equal(savedDownload[0].kind,'project-download');assert.equal(savedDownload[0].id,downloadJob);
  run('pendingOperations.clear();updatePackageState=null;updateCandidate=null;restoreOperationRecords()');assert.equal(element('package-update-upload').disabled,true);
  fetchHook=async url=>url===downloadPoll?response({ok:true,candidate:downloadedCandidate}):undefined;requests.length=0;await run('resumeManagementOperations()');assert.equal(requests.filter(r=>r.options.method==='POST').length,0);assert.equal(run('updateCandidate.version'),'1.2');assert.equal(element('package-update-install').disabled,false);assert.equal(run('pendingOperations.size'),0);
  fetchHook=async url=>url==='/api/project/update/download'?response({ok:true,result_omitted:true,refresh_required:true}):url==='/api/project/update/status'?response({ok:true,supported:true,phase:'validated',candidate:downloadedCandidate}):undefined;requests.length=0;await run('downloadProjectUpdate()');assert.deepEqual(requests.map(r=>r.url),['/api/project/update/download','/api/project/update/status']);assert.equal(run('updateCandidate.id'),updateId);
  element('project-update-proxy').checked=false;run('projectProxyChanged()');fetchHook=null;await run('checkProjectUpdates()');fetchHook=async(url,options)=>url==='/api/project/update/download'?(assert.deepEqual(JSON.parse(options.body),{proxy:false}),response({ok:true,candidate:downloadedCandidate})):undefined;requests.length=0;await run('downloadProjectUpdate()');assert.equal(requests.length,1);fetchHook=null;
  console.log('PASS GitHub candidate download: proxy-only request payload, status gating, async operation recovery, no repeated writes, upload exclusion and manual install confirmation');

  run('componentLoading=null;componentBusy=false;componentUncertain=false;componentReadFailed=false;pendingOperations.clear()');
  for(const field of ['componentBusy','componentUncertain','componentReadFailed']){run(field+'=true');requests.length=0;assert.equal(await run('performMihomoSettingsSave(true)'),false);assert.equal(requests.length,0);assert.match(element('settings-save-state').textContent,/先获取组件状态/);run(field+'=false');}
  run("pendingOperations.set('e'.repeat(32),{kind:'components'})");requests.length=0;assert.equal(await run('performMihomoSettingsSave(true)'),false);assert.equal(requests.length,0);run('pendingOperations.clear()');
  let finishComponentRead;context.componentReadWait=new Promise(resolve=>finishComponentRead=resolve);run('componentLoading=componentReadWait;componentBusy=true');let saveFinished=false;const waitingSave=run('performMihomoSettingsSave(true)').then(value=>{saveFinished=true;return value;});await settle();assert.equal(saveFinished,false,'saving waits for the in-flight component snapshot');finishComponentRead();assert.equal(await waitingSave,false);run('componentLoading=null;componentBusy=false');
  console.log('PASS component/configuration coordination: unresolved component mutations block settings writes and in-flight state reads finish before saving');

  // Model editable provider rows and hidden inputs for reset behavior. The usual
  // stub deliberately skips HTML parsing; these form checks need their values.
  const formRows=new Map(),originalQueryAll=document.querySelectorAll;
  function modelFormRows(id,rowClass){
    const container=element(id);
    Object.defineProperty(container,'innerHTML',{configurable:true,get(){return this._html;},set(value){
      this._html=String(value);this.htmlWrites++;
      const starts=[...this._html.matchAll(new RegExp('<div class="[^"\\n]*\\b'+rowClass+'\\b[^"\\n]*"[^>]*>','g'))];
      formRows.set('.'+rowClass,starts.map((start,index)=>{
        const markup=this._html.slice(start.index,starts[index+1]?.index??this._html.length),fields=new Map(),row=new Element();
        row.dataset.index=/data-index="([^"]*)"/.exec(start[0])?.[1];
        for(const match of markup.matchAll(/<input\b[^>]*data-field="([^"]+)"[^>]*>|<select\b[^>]*data-field="([^"]+)"[^>]*>([\s\S]*?)<\/select>/g)){
          const field=new Element(),name=match[1]||match[2];
          if(match[1]){field.value=/\bvalue="([^"]*)"/.exec(match[0])?.[1]||'';field.checked=/\schecked(?:\s|>|=)/.test(match[0]);}
          else{const options=[...match[3].matchAll(/<option\b[^>]*>/g)],selected=options.find(option=>/\sselected(?:\s|>)/.test(option[0]))||options[0];field.value=/\bvalue="([^"]*)"/.exec(selected?.[0]||'')?.[1]||'';}
          fields.set(name,field);
        }
        row.querySelector=selector=>fields.get(/data-field="([^"]+)"/.exec(selector)?.[1])||null;return row;
      }));
    }});
  }
  modelFormRows('mh-proxy-providers','mh-proxy-row');modelFormRows('mh-rule-providers','mh-rule-provider-row');modelFormRows('mh-proxy-groups','mh-group-row');
  Object.defineProperty(element('mh-default-policy'),'innerHTML',{configurable:true,get(){return this._html;},set(value){this._html=String(value);this.htmlWrites++;const option=[...this._html.matchAll(/<option\b[^>]*>/g)].find(match=>/\sselected(?:\s|>)/.test(match[0]));this.value=/\bvalue="([^"]*)"/.exec(option?.[0]||'')?.[1]||'PROXY';}});
  const resetInputIds=['mh-quanx-url','mh-quanx-active','mh-quanx-enabled','mh-dns-mode','mh-dns-nameserver','mh-dns-bootstrap','mh-dns-proxy-server','mh-dns-fallback','mh-dns-respect-rules'];
  for(const id of resetInputIds)element(id).pane=panes.find(pane=>pane.dataset.mhPane===(id.startsWith('mh-dns-')?'dns':'rules'));
  document.querySelectorAll=selector=>formRows.get(selector)||(selector==='[data-mh-pane] input[id], [data-mh-pane] textarea[id], [data-mh-pane] select[id]'?resetInputIds.map(element):originalQueryAll.call(document,selector));
  run('let componentTunDirty=false;');
  const resetSettings=serdeOrdered({...settingsFixture,enabled:false,redirect_enabled:false,ad_rules_enabled:false,quanx_enabled:true,quanx_config_url:'',quanx_auto_update:false,daily_restart_enabled:true,proxy_providers:[],rule_providers:[],proxy_groups:[],imported_proxy_groups:[],dns:{enhanced_mode:'redir-host',nameserver:['https://doh.pub/dns-query','https://dns.alidns.com/dns-query'],default_nameserver:['119.29.29.29','223.5.5.5'],proxy_server_nameserver:['https://doh.pub/dns-query','https://dns.alidns.com/dns-query'],fallback:[],respect_rules:false}});
  const resetResult=serdeOrdered({ok:true,defaults_restored:true,settings:resetSettings,status:{enabled:false,running:false,binary_found:true,lan_interface:'br-lan',redirect_enabled:false,quanx_enabled:true}});
  context.resetSettings=resetSettings;
  function seedResetDraft(){
    context.preResetSettings=serdeOrdered({...settingsFixture,proxy_providers:[{name:'saved-subscription',url:'https://saved.invalid/subscription',update_interval_minutes:360}],rule_providers:[{enabled:true,name:'saved-rule',url:'https://saved.invalid/rules',behavior:'domain',format:'yaml',policy:'PROXY',update_interval_hours:24}],proxy_groups:[{name:'saved-group',group_type:'select',filter:'saved',members:['DIRECT']}],quanx_config_url:'https://saved.invalid/quanx',dns:{...settingsFixture.dns,enhanced_mode:'fake-ip',nameserver:['8.8.4.4']}});
    run("mhCurrentTab='settings';renderMihomoSettings(preResetSettings);mhSavedSettings=structuredClone(preResetSettings);componentTunDirty=true");
    element('mh-dns-nameserver').value='9.9.9.9';element('mh-dns-fallback').value='https://draft.invalid/dns-query';element('mh-quanx-url').value='https://draft.invalid/quanx';element('mh-quanx-active').checked=false;
    formRows.get('.mh-proxy-row')[0].querySelector('[data-field="name"]').value='draft-subscription';formRows.get('.mh-proxy-row')[0].querySelector('[data-field="url"]').value='https://draft.invalid/subscription';
    formRows.get('.mh-rule-provider-row')[0].querySelector('[data-field="name"]').value='draft-rule';formRows.get('.mh-group-row')[0].querySelector('[data-field="filter"]').value='draft-filter';
    const draft=JSON.parse(JSON.stringify(run('readMihomoSettings()')));assert.equal(draft.proxy_providers[0].name,'draft-subscription');assert.equal(draft.rule_providers[0].name,'draft-rule');assert.equal(draft.proxy_groups[0].filter,'draft-filter');assert.equal(draft.dns.nameserver[0],'9.9.9.9');assert.equal(run('componentTunDirty'),true);
  }
  async function assertResetDraftAndNextSave(label){
    const draft=JSON.parse(JSON.stringify(run('readMihomoSettings()')));
    assert.deepEqual(draft.proxy_providers,[],label+' must clear subscription drafts');assert.deepEqual(draft.rule_providers,[],label+' must clear rule drafts');assert.deepEqual(draft.proxy_groups,[],label+' must clear policy drafts');assert.deepEqual(draft.dns,resetSettings.dns,label+' must replace hidden DNS drafts');
    assert.equal(draft.quanx_config_url,'');assert.equal(draft.quanx_enabled,true);assert.equal(draft.daily_restart_enabled,true);assert.equal(draft.ad_rules_enabled,false);assert.equal(draft.enabled,false);assert.equal(run('componentTunDirty'),false,label+' must release the old TUN draft');assert.deepEqual(JSON.parse(JSON.stringify(run('mhSavedSettings'))),resetSettings);
    assert.equal(element('mh-proxy-providers').innerHTML.includes('draft-subscription'),false);assert.equal(element('mh-rule-providers').innerHTML.includes('draft-rule'),false);assert.equal(element('mh-dns-nameserver').value,resetSettings.dns.nameserver.join(String.fromCharCode(10)));assert.equal(element('mh-quanx-url').value,'');
    requests.length=0;assert.equal(await run('saveMihomoSettings(true)'),true);assert.equal(requests.length,0,label+' unchanged save must not re-submit old configuration');
    element('mh-mixed-port').value='2444';
    fetchHook=async(url,options)=>url==='/api/mihomo/settings/patch'?response({...resetResult,settings:{...resetSettings,...JSON.parse(options.body)}}):undefined;
    assert.equal(await run('saveMihomoSettings(true)'),true);assert.deepEqual(JSON.parse(requests.find(request=>request.url==='/api/mihomo/settings/patch').options.body),{mixed_port:2444},label+' next edit must submit only that edit');
  }
  asyncMode='';run('clearPendingOperations();programMaintenanceBusy=false');context.window.confirm=()=>true;
  seedResetDraft();fetchHook=async url=>url==='/api/program/defaults/restore'?response(resetResult):undefined;requests.length=0;
  run("requestProgramMaintenance('defaults')");await run('confirmProgramMaintenance()');
  assert.deepEqual(requests.map(request=>request.url),['/api/program/defaults/restore']);assert.deepEqual(JSON.parse(requests[0].options.body),{confirmed:true});assert.match(element('program-maintenance-status').textContent,/已恢复默认/);
  await assertResetDraftAndNextSave('direct reset');
  console.log('PASS defaults direct result: hidden subscription/rule/DNS/QX drafts replaced, TUN dirty state cleared, unchanged save sends nothing and next save includes only its new edit');

  seedResetDraft();const resetJob='f'.repeat(32),resetPoll='/api/mihomo/operations?id='+resetJob;
  fetchHook=async url=>{if(url==='/api/program/defaults/restore')return response({ok:true,pending:true,operation_id:resetJob},202);if(url===resetPoll)throw new Error('synthetic reset polling disconnect');};requests.length=0;
  run("requestProgramMaintenance('defaults')");await run('confirmProgramMaintenance()');assert.equal(run('pendingOperations.size'),1);assert.equal(JSON.parse(sessionValues.get('meridian.operations.v1'))[0].kind,'maintenance');assert.match(element('program-maintenance-status').textContent,/勿重复提交/);
  run('pendingOperations.clear();restoreOperationRecords()');
  fetchHook=async url=>url===resetPoll?response({ok:true,defaults_restored:true,result_omitted:true,refresh_required:true}):url==='/api/components'?response(resetResult):undefined;requests.length=0;
  await run('resumeManagementOperations()');assert.deepEqual(requests.map(request=>request.url),[resetPoll,'/api/components']);assert.equal(requests.filter(request=>request.options.method==='POST').length,0,'reset recovery must poll without repeating the reset');assert.equal(run('pendingOperations.size'),0);assert.match(element('operation-status').textContent,/已完成/);
  await assertResetDraftAndNextSave('recovered reset');
  fetchHook=null;document.querySelectorAll=originalQueryAll;
  console.log('PASS defaults recovery: accepted reset survives disconnect, defaults marker remains through state refresh, hidden drafts reset and later saves cannot reinstate old configuration');
})().catch(error => {console.error(error);process.exitCode=1;});
