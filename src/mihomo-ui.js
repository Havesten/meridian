let mhRuntime = {nodes:[], providers:[], groups:[], connections:[]};
let mhRuntimeLoading = false;
let mhConnectionsLoading = false;
let mhConnectionsSequence = 0;
let mhConnectionsController = null;
let mhConnectionsTarget = null;
let mhSelectedGroup = 'PROXY';
let mhPolicyBase = [];
let mhLastStatus = null;
let mhBusy = false;
let mhSavedSettings = null;
let mhCurrentTab = 'overview';
const mhRenderKeys = new Map();
const mhLabels = {Selector:'手动选择', URLTest:'自动测速', Fallback:'故障切换', LoadBalance:'负载均衡'};

function showMihomoTab(name) {
  const descriptions = {overview:['概览','设备与网络运行状态。'],policies:['分流策略','管理策略组与代理出口。'],subscriptions:['订阅节点','管理订阅及节点状态。'],dns:['DNS','配置解析模式与上游服务。'],rules:['规则','管理分流配置与规则源。'],blocking:['拦截列表','管理域名拦截与 DNS 归零规则。'],traffic:['流量统计','查看用量与上传、下载占比。'],settings:['运行设置','配置服务、端口与定时任务。'],access:['访问控制','管理远程入口与登录保护。'],terminal:['SSH 终端','管理设备终端会话。'],ads:['广告拦截','管理广告域名策略。'],about:['关于','版本信息与软件更新。']};
  if (!descriptions[name]) return;
  if(name==='terminal' && !window.sr7410Enabled){toast('请先启用 ZTE SR7410 平台扩展');return;}
  if(name!==mhCurrentTab)cancelMihomoConnections();
  mhCurrentTab = name;
  const terminalPane = document.querySelector('[data-mh-pane="terminal"]');
  const leavingTerminal = terminalPane && !terminalPane.hidden && name !== 'terminal';
  document.querySelectorAll('[data-mh-pane]').forEach(p => { p.hidden = p.dataset.mhPane !== name; p.classList.remove('page-enter'); if(!p.hidden){void p.offsetWidth;p.classList.add('page-enter');} });
  document.querySelectorAll('[data-mh-tab]').forEach(b => {b.classList.toggle('on', b.dataset.mhTab === name);b.setAttribute('aria-current',b.dataset.mhTab===name?'page':'false');});
  document.getElementById('page-title').textContent = descriptions[name][0];
  document.getElementById('page-name').textContent = descriptions[name][0];
  document.getElementById('page-kicker').textContent = name==='about'?'项目':'设备与网络';
  document.getElementById('page-description').textContent = descriptions[name][1];
  document.getElementById('page-save').hidden = !['policies','subscriptions','dns','rules','settings'].includes(name);
  if(name==='terminal'){const frame=document.getElementById('terminal-frame');if(frame&&!frame.src)frame.src=frame.dataset.src;}
  if(leavingTerminal){const frame=document.getElementById('terminal-frame');if(frame?.contentWindow)frame.contentWindow.postMessage({type:'meridian-terminal-close'},window.location.origin);}
  if(typeof toggleSidebar==='function')toggleSidebar(false);
  if(name==='access' && typeof loadAccessSettings==='function')loadAccessSettings();
  if(name==='traffic')loadTrafficStats(true);
  if(name==='ads'){loadAdRulesStatus();loadAdBlockRecords(true);}
  if(name==='about' && typeof loadProjectVersion==='function')loadProjectVersion();
  if(name==='settings'&&typeof loadComponents==='function')loadComponents(true);
  renderActiveMihomoRuntime();
  loadMihomoRuntime();
  if(document.querySelector('[data-mh-pane='+name+'] details[data-connections]')?.open)loadMihomoConnections();
}

function cancelMihomoConnections() {
  mhConnectionsSequence++;
  mhConnectionsLoading=false;
  mhConnectionsTarget=null;
  mhRuntime={...mhRuntime,connections:[]};
  const controller=mhConnectionsController;
  mhConnectionsController=null;
  controller?.abort();
}

document.querySelectorAll('[data-connections]').forEach(target=>target.addEventListener('toggle',()=>{
  if(target.open){
    const pane=target.closest('[data-mh-pane]');
    if(pane&&!pane.hidden&&pane.dataset.mhPane===mhCurrentTab)loadMihomoConnections();
  }else if(target===mhConnectionsTarget){
    cancelMihomoConnections();
    const body=target.querySelector('tbody');
    if(body)body.innerHTML='<tr><td colspan="3" class="muted">展开后读取连接状态</td></tr>';
  }
}));
window.addEventListener('pagehide',cancelMihomoConnections);
document.addEventListener('visibilitychange',()=>{
  if(!document.hidden&&document.querySelector('[data-mh-pane='+mhCurrentTab+'] details[data-connections]')?.open)loadMihomoConnections();
});

let adRulesBusy=false;
let adRulesState=null;
let adRulesStatusRequest=0;
let adRecordsLoading=false;
let adRecordsLastRequest=0;

function renderAdRulesState(state){
  adRulesState={installed:!!state.installed,enabled:!!state.installed&&!!state.enabled,rule_count:Number(state.rule_count)||0};
  const badge=document.getElementById('ad-rules-status');
  const count=adRulesState.rule_count.toLocaleString();
  badge.textContent=adRulesState.installed?(adRulesState.enabled?'已启用':'已关闭')+' · '+count+' 条':'尚未导入';
  badge.className='badge '+(adRulesState.enabled?'ok':'dim');
  const toggle=document.getElementById('ad-rules-enabled');
  toggle.checked=adRulesState.enabled;
  updateAdRulesControls();
}

function updateAdRulesControls(){
  document.getElementById('ad-rules-enabled').disabled=adRulesBusy||!adRulesState?.installed;
  document.getElementById('ad-rules-validate').disabled=adRulesBusy;
  document.getElementById('ad-rules-import').disabled=adRulesBusy;
}

async function loadAdRulesStatus(){
  const badge=document.getElementById('ad-rules-status');
  if(!badge||adRulesBusy)return;
  const request=++adRulesStatusRequest;
  try{
    const r=await apiFetch('/api/mihomo');
    const d=await r.json();
    if(!r.ok||d.ok===false)throw new Error(d.error||'获取策略状态失败');
    if(request!==adRulesStatusRequest||adRulesBusy)return;
    renderAdRulesState(d.ad_rules||{});
  }catch(e){if(request!==adRulesStatusRequest||adRulesBusy)return;badge.textContent='获取状态失败';badge.className='badge warn';document.getElementById('ad-rules-enabled').disabled=true;document.getElementById('ad-rules-error').textContent=e.message;}
}

async function toggleAdRules(){
  const toggle=document.getElementById('ad-rules-enabled');
  if(adRulesBusy||!adRulesState?.installed){toggle.checked=!!adRulesState?.enabled;return;}
  const previous={...adRulesState};
  const enabled=toggle.checked;
  const error=document.getElementById('ad-rules-error');
  error.textContent='';
  adRulesBusy=true;++adRulesStatusRequest;updateAdRulesControls();
  try{
    const r=await apiFetch('/api/mihomo/ad-rules/toggle',{method:'POST',body:JSON.stringify({enabled})});
    const d=await r.json();
    if(!r.ok||d.ok===false)throw new Error(d.error||'广告策略开关保存失败');
    renderAdRulesState(d.ad_rules||{});
    for(const settings of [mihomoSettings,mhSavedSettings])if(settings)settings.ad_rules_enabled=adRulesState.enabled;
    toast(adRulesState.enabled?'广告策略已启用':'广告策略已关闭，保留规则及记录');
  }catch(e){renderAdRulesState(previous);error.textContent=e.message||'广告策略保存失败，已恢复原状态。';}
  finally{adRulesBusy=false;updateAdRulesControls();}
}
document.addEventListener('change',event=>{if(event.target.id==='ad-rules-enabled')toggleAdRules();});

async function runAdRules(operation){
  if(adRulesBusy)return;
  const url=document.getElementById('ad-rules-url').value.trim();
  const error=document.getElementById('ad-rules-error');
  const preview=document.getElementById('ad-rules-preview');
  error.textContent='';preview.textContent='';
  if(!url){error.textContent='请输入 HTTPS 策略文件地址。';return;}
  adRulesBusy=true;++adRulesStatusRequest;updateAdRulesControls();
  try{
    const endpoint=operation==='import'?'/api/mihomo/ad-rules/import':'/api/mihomo/ad-rules/validate';
    const useProxyEl = document.getElementById('ad-rules-use-proxy');
    const payload = {url};
    if (useProxyEl) payload.use_proxy = !!useProxyEl.checked;
    const r=await apiFetch(endpoint,{method:'POST',body:JSON.stringify(payload)});
    const d=await r.json();
    if(!r.ok||d.ok===false)throw new Error(d.error||'策略校验失败');
    if(d.result_omitted){if(d.ad_rules)renderAdRulesState(d.ad_rules);preview.textContent=operation==='import'?'导入完成，策略状态已刷新。':'校验完成，详细结果未保留，可重新验证。';return;}
    const count=Number(d.rule_count)||0;
    const sample=Array.isArray(d.preview)?d.preview.slice(0,8):[];
    preview.textContent='校验通过：'+count.toLocaleString()+' 条规则'+(sample.length?'。示例：'+sample.join('、'):'。');
    if(operation==='import'){
      renderAdRulesState(d.ad_rules||{});
      toast(adRulesState.enabled?'广告策略已导入并启用':'广告策略已导入，保持关闭');
    }else toast('策略校验通过，尚未导入');
  }catch(e){error.textContent=e.message||'策略校验失败，当前策略未变更。';}
  finally{adRulesBusy=false;updateAdRulesControls();}
}
function validateAdRules(){return runAdRules('validate');}
function importAdRules(){return runAdRules('import');}

function renderAdBlockRecords(records){
  const body=document.getElementById('ad-block-records');
  body.replaceChildren();
  if(!Array.isArray(records)||!records.length){const row=document.createElement('tr'),cell=document.createElement('td');cell.colSpan=2;cell.className='muted';cell.textContent='暂无广告策略拦截记录';row.append(cell);body.append(row);return;}
  for(const record of records){
    const row=document.createElement('tr');
    const time=document.createElement('td');const stamp=record.timestamp;
    const date=new Date(typeof stamp==='number'?stamp*1000:stamp);
    time.textContent=Number.isNaN(date.getTime())?'—':date.toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'});
    const host=document.createElement('td');host.className='mono';host.textContent=String(record.host||'未知目标').slice(0,253);
    row.append(time,host);body.append(row);
  }
}

async function loadAdBlockRecords(force=false){
  if(adRecordsLoading||(!force&&Date.now()-adRecordsLastRequest<10000))return;
  const pane=document.querySelector('[data-mh-pane=ads]');
  const status=document.getElementById('ad-records-status');
  adRecordsLoading=true;adRecordsLastRequest=Date.now();pane.setAttribute('aria-busy','true');
  try{
    const r=await apiFetch('/api/mihomo/ad-block-records');
    const d=await r.json();
    if(!r.ok||d.ok===false)throw new Error(d.error||'获取拦截记录失败');
    renderAdBlockRecords(d.records);
    status.textContent=(d.records||[]).length?'共 '+d.records.length+' 条记录（按时间倒序）':'尚无广告策略拦截记录。';
    if(d.storage){
      const storage=d.storage;
      if(storage.pending)status.textContent+=' · '+storage.pending+' 条等待保存';
      if(storage.dropped)status.textContent+=' · 队列已丢弃 '+storage.dropped+' 条';
      if(storage.clear_pending)status.textContent+=' · 正在重试清除记录';
      if(storage.last_error)status.textContent+=' · 存储暂不可用，正在重试';
    }
  }catch(e){status.textContent=e.message||'获取拦截记录失败。';}
  finally{adRecordsLoading=false;pane.setAttribute('aria-busy','false');}
}

async function clearAdBlockRecords(){
  if(!window.confirm('确认清除已保存的广告拦截记录？'))return;
  const status=document.getElementById('ad-records-status');
  try{
    const r=await apiFetch('/api/mihomo/ad-block-records/clear',{method:'POST'});
    const d=await r.json();
    if(!r.ok||d.ok===false)throw new Error(d.error||'记录清除失败');
    renderAdBlockRecords([]);status.textContent='拦截记录已清除。';toast('拦截记录已清除');
  }catch(e){status.textContent=e.message||'记录清除失败。';}
}

function validMihomoLanInterface(name) {
  return typeof name === 'string' && /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/.test(name) && name !== 'lo';
}

function renderMihomoLanInterfaces(status) {
  const list = document.getElementById('mh-lan-interfaces');
  if (!list || !Array.isArray(status.available_lan_interfaces)) return;
  const names = [...new Set(status.available_lan_interfaces.filter(validMihomoLanInterface))].sort();
  const key = JSON.stringify(names);
  if (mhRenderKeys.get('lan-interfaces') === key) return;
  mhRenderKeys.set('lan-interfaces', key);
  list.replaceChildren(...names.map(name => {
    const option = document.createElement('option');
    option.value = name;
    return option;
  }));
}

function updateMihomoOverview(status) {
  mhLastStatus = status;
  const active = !!status.redirect_enabled;
  const button = document.getElementById('mh-transparent-btn');
  button.disabled = false;
  button.textContent = active ? '关闭 LAN 接管' : '启用 LAN 接管';
  button.className = active ? '' : 'sec';
  const lan = validMihomoLanInterface(status.lan_interface) ? ' · ' + status.lan_interface : '';
  document.getElementById('mh-routing-state').textContent = (active ? 'LAN 接管 · 已启用 IPv4 TCP / DNS' : 'LAN 接管 · 已关闭') + lan;
  document.getElementById('mh-entry-help').textContent = active
    ? 'IPv4 TCP 与 DNS 已按分流规则处理。'
    : 'LAN 接管已关闭，手动代理仍可用。';
  document.getElementById('overview-core-state').textContent=status.running?'核心运行中':'核心未运行';
  document.getElementById('core-dot').classList.toggle('running',!!status.running);
  document.getElementById('overview-rule-state').textContent=status.quanx_enabled===false?'QX 分流已关闭':status.quanx_last_error?'最近更新未完成':status.quanx_last_update_unix?'分流规则已加载':'尚无更新记录';
  document.getElementById('overview-rule-count').textContent=status.quanx_imported_rule_count ?? '—';
  document.getElementById('overview-rule-skipped').textContent=status.quanx_skipped_rule_count ?? '—';
  document.getElementById('overview-rule-updated').textContent=status.quanx_last_update_unix?new Date(status.quanx_last_update_unix*1000).toLocaleString():'—';
}

async function toggleMihomoRedirect() {
  if (mhBusy) return;
  if(!mhLastStatus?.redirect_enabled&&typeof componentRequireBase==='function'&&!componentRequireBase())return;
  if(!mhLastStatus?.redirect_enabled&&typeof componentRequireLanRedirect==='function'&&!componentRequireLanRedirect())return;
  mhBusy = true;
  const button = document.getElementById('mh-transparent-btn');
  button.disabled = true;
  try {
    const enabled = !mhLastStatus?.redirect_enabled;
    const patch = enabled ? {enabled:true, redirect_enabled:true} : {redirect_enabled:false};
    const d = await mihomoControl('/api/mihomo/settings/patch', patch);
    // Only update the two switch fields; keep unrelated form edits intact.
    for (const key of ['enabled','redirect_enabled']) {
      mihomoSettings[key] = d.settings[key];
      if (mhSavedSettings) mhSavedSettings[key] = d.settings[key];
    }
    document.getElementById('mh-enabled').checked = d.settings.enabled;
    document.getElementById('mh-redirect-enabled').checked = d.settings.redirect_enabled;
    renderMihomoStatus(d.status);
    await loadMihomoRuntime();
    toast(d.status.redirect_enabled ? 'LAN 接管已启用' : 'LAN 接管已关闭');
  } catch (error) { toast(error.message); }
  finally { mhBusy = false; button.disabled = false;if(typeof applyComponentAvailability==='function')applyComponentAvailability(); }
}

async function loadMihomoRuntime(showError=false, forceFull=false) {
  if (mhRuntimeLoading || document.hidden) return;
  const tab = mhCurrentTab;
  const full = forceFull || tab === 'policies' || tab === 'subscriptions';
  if (!full && tab !== 'overview') return;
  const version=full&&!forceFull&&typeof mhRuntime.topology_version==='string'?mhRuntime.topology_version:'';
  const url=full?'/api/mihomo/runtime'+(version?'?topology_version='+encodeURIComponent(version):''):'/api/mihomo/overview';
  if(!showError&&!forceFull&&!readRetryReady(url))return;
  mhRuntimeLoading = true;
  let refreshTopology = false;
  try {
    const r = await apiFetch(url);
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '节点状态加载失败');
    if(full&&d.runtime.topology_unchanged&&(!version||d.runtime.topology_version!==version)){refreshTopology=true;return;}
    acceptMihomoRuntime(d.runtime, !full);
    refreshTopology = !full && d.runtime.running && (d.runtime.node_count == null || d.runtime.group_count == null);
    document.getElementById('mh-runtime-error').textContent = d.runtime.running ? '' : '核心已停止，请在运行设置中启动。';
  } catch (error) {
    document.getElementById('mh-runtime-error').textContent = error.message+'。'+staleReadMessage(url);
    if (showError) toast(error.message);
  } finally {
    mhRuntimeLoading = false;
    if (tab !== mhCurrentTab) loadMihomoRuntime();
    else if (refreshTopology) loadMihomoRuntime(false, true);
  }
}

function acceptMihomoRuntime(runtime, overview=false) {
  if (overview || runtime.topology_unchanged) {
    mhRuntime = {...mhRuntime, ...runtime};
    if (!runtime.running) {
      mhRuntime = {...mhRuntime,nodes:[],providers:[],groups:[],connections:[]};
      document.querySelectorAll('[data-connections] tbody').forEach(body=>{
        body.innerHTML='<tr><td colspan="3" class="muted">核心已停止</td></tr>';
      });
    }
  } else mhRuntime = runtime;
  const nodes = !runtime.running ? 0 : overview||runtime.topology_unchanged ? runtime.node_count : runtime.nodes.length;
  const groups = !runtime.running ? 0 : overview||runtime.topology_unchanged ? runtime.group_count : runtime.groups.length;
  if (nodes != null) {
    document.getElementById('mh-node-count').textContent = '订阅节点 · ' + nodes;
    document.getElementById('sys-badge').textContent = 'Mihomo · ' + nodes + ' 节点';
  }
  if (groups != null) document.getElementById('mh-group-count').textContent = '策略组 · ' + groups;
  document.getElementById('s-conns').textContent = runtime.connection_count ?? runtime.traffic?.connections ?? '—';
  if(typeof renderCoreTraffic==='function')renderCoreTraffic(runtime);
  if (!mhRuntime.groups.some(g => g.name === mhSelectedGroup)) mhSelectedGroup = mhRuntime.groups[0]?.name || 'PROXY';
  renderActiveMihomoRuntime();
}

function renderRuntimeSection(name, data, render, view=[]) {
  const version=typeof mhRuntime.topology_version==='string'&&mhRuntime.topology_version;
  const key=JSON.stringify(version?[version,...view]:data);
  if(mhRenderKeys.get(name)===key)return;
  render();mhRenderKeys.set(name,key);
}

function renderActiveMihomoRuntime() {
  if(mhCurrentTab==='policies')renderRuntimeSection('policies',[mhRuntime.groups,mhRuntime.nodes,mhSelectedGroup,mhBusy],renderMihomoPolicies,[mhSelectedGroup,mhBusy]);
  if(mhCurrentTab==='subscriptions'){
    renderRuntimeSection('nodes',[mhRuntime.nodes,document.getElementById('mh-node-search').value],renderMihomoNodes,[document.getElementById('mh-node-search').value]);
    renderRuntimeSection('providers',mhRuntime.providers,()=>{
      document.getElementById('mh-provider-status').innerHTML = mhRuntime.providers.map(p =>
    '<div class="mh-provider-state"><div><strong>' + esc(p.name) + '</strong> · ' + p.node_count + ' 个节点' +
    '<div class="muted mh-caption">' + (p.updated_at && !p.updated_at.startsWith('0001') ? '上次更新 ' + esc(new Date(p.updated_at).toLocaleString()) : '尚未更新') +
    (p.node_count ? '' : ' · 检查订阅格式、有效期与网络') + '</div></div>' +
    '<button class="sec sm" data-name="' + esc(p.name) + '" data-command="refreshMihomoProvider(this)">立即更新</button></div>'
  ).join('');
    });
  }
}

async function loadMihomoConnections(showError=false){
  const tab=mhCurrentTab;
  const target=tab==='overview'?document.querySelector('[data-mh-pane=overview] details[data-connections]'):tab==='policies'?document.querySelector('[data-mh-pane=policies] details.mh-details[data-connections]'):null;
  if(!target?.open||mhConnectionsLoading||document.hidden)return;
  const sequence=++mhConnectionsSequence;
  const controller=new AbortController();
  mhConnectionsController=controller;
  mhConnectionsTarget=target;
  mhConnectionsLoading=true;
  const body=target.querySelector('tbody');
  if(body)body.innerHTML='<tr><td colspan="4" class="muted">正在读取活动连接…</td></tr>';
  try{
    const response=await apiFetch('/api/mihomo/connections',{signal:controller.signal});const data=await response.json();
    if(!response.ok||!data.ok)throw new Error(data.error||'连接状态加载失败');
    if(sequence!==mhConnectionsSequence||tab!==mhCurrentTab||!target.open||!target.closest('[data-mh-pane]')||target.closest('[data-mh-pane]').hidden)return;
    mhRuntime={...mhRuntime,connections:data.runtime.connections||[]};
    const html=mhRuntime.connections.map(c=>'<tr><td>'+esc(c.host||c.destination)+'<div class="muted mh-caption">'+esc(c.source)+'</div></td><td>'+esc(c.rule+(c.rule_payload?' · '+c.rule_payload:''))+'</td><td>'+esc((c.chains||[]).join(' ← '))+'</td><td>'+(c.id?'<button class="sec sm" data-name="'+esc(c.id)+'" data-command="closeMihomoConnection(this)">断开</button>':'—')+'</td></tr>').join('')||'<tr><td colspan="4" class="muted">暂无活动连接</td></tr>';
    if(body)body.innerHTML=html;
  }catch(error){
    if(error.name!=='AbortError'&&sequence===mhConnectionsSequence&&body){body.innerHTML='<tr><td colspan="4" class="muted">'+esc(error.message||'连接状态加载失败')+'</td></tr>';if(showError)toast(error.message);}
  }finally{if(sequence===mhConnectionsSequence){mhConnectionsLoading=false;mhConnectionsController=null;mhConnectionsTarget=null;}}
}

async function closeMihomoConnection(button) {
  const id = button?.dataset?.name || '';
  if (!id) return;
  button.disabled = true;
  try {
    await mihomoControl('/api/mihomo/connections/close', {id});
    toast('连接已断开');
    loadMihomoConnections(false);
  } catch (error) { toast(error.message || '断开连接失败'); button.disabled = false; }
}

async function closeAllMihomoConnections() {
  try {
    await mihomoControl('/api/mihomo/connections/close', {});
    toast('已断开全部连接');
    loadMihomoConnections(false);
  } catch (error) { toast(error.message || '断开连接失败'); }
}

function renderMihomoPolicies() {
  document.getElementById('mh-policy-list').innerHTML = mhRuntime.groups.map(g =>
    '<button class="mh-policy-button ' + (g.name === mhSelectedGroup ? 'on' : '') + '" data-name="' + esc(g.name) + '" data-command="setMihomoGroup(this.dataset.name)">' +
    '<strong>' + esc(g.name === 'PROXY' ? '默认代理 · PROXY' : g.name) + '</strong><span>' + esc(g.selected || '由核心选路') + '</span></button>'
  ).join('') || '<div class="muted">等待核心加载策略组…</div>';
  renderMihomoCandidates();
}

function setMihomoGroup(name) {
  mhSelectedGroup = name;
  document.getElementById('mh-policy-search').value = '';
  renderMihomoPolicies();
}

function mihomoNodeDelay(node, failed='未通过测试') {
  if (node.alive === false) return failed;
  return typeof node.delay_ms === 'number' && Number.isFinite(node.delay_ms) && node.delay_ms >= 0
    ? node.delay_ms + ' ms' : '未测速';
}

function renderMihomoCandidates() {
  const group = mhRuntime.groups.find(g => g.name === mhSelectedGroup);
  const empty = group?.members.length === 1 && group.members[0] === 'REJECT';
  document.getElementById('mh-policy-title').textContent = group?.name || '选择策略组';
  document.getElementById('mh-test-group').disabled = !group || mhBusy;
  document.getElementById('mh-policy-current').textContent = group
    ? empty ? '无匹配节点，已阻止连接。请检查订阅或筛选条件。'
      : (mhLabels[group.group_type] || group.group_type) + ' · 当前 ' + (group.selected || '由核心选路') + ' · ' + group.members.length + ' 个候选'
    : '';
  const query = document.getElementById('mh-policy-search').value.trim().toLowerCase();
  const members = (group?.members || []).filter(name => name.toLowerCase().includes(query));
  const nodes = new Map(mhRuntime.nodes.map(n => [n.name,n]));
  document.getElementById('mh-policy-candidates').innerHTML = members.slice(0,200).map(name => {
    const node = nodes.get(name);
    const unavailable=typeof componentNodeUnavailableReason==='function'?componentNodeUnavailableReason(node||name):'';
    const info = unavailable || (node ? node.node_type + ' · ' + mihomoNodeDelay(node)
      : name === 'DIRECT' ? '直连' : name.startsWith('REJECT') ? '拒绝连接' : '策略组');
    return '<button class="mh-candidate ' + (name === group.selected ? 'on' : '') + '" data-name="' + esc(name) + '" ' +
      (group.group_type !== 'Selector' || mhBusy || unavailable ? 'disabled' : '') + ' data-command="selectMihomoNode(this.dataset.name)"><strong>' +
      esc(name) + '</strong><span>' + esc(info) + '</span></button>';
  }).join('') + (members.length > 200 ? '<p class="muted mh-caption">显示前 200 项，可搜索其他节点。</p>' : '') || '<p class="muted">无匹配节点，请检查订阅或筛选条件。</p>';
}

async function selectMihomoNode(name) {
  if (mhBusy) return;
  if(typeof componentRequireBase==='function'&&!componentRequireBase())return;
  if(typeof componentNodeAvailable==='function'&&!componentNodeAvailable(name)){toast(componentNodeUnavailableReason(name));return;}
  mhBusy = true;
  renderMihomoCandidates();
  try {
    const d = await mihomoControl('/api/mihomo/select', {group:mhSelectedGroup,node:name});
    acceptMihomoRuntime(d.runtime);
    toast('已切换 ' + mhSelectedGroup + ' → ' + name + '，新连接生效');
  } catch (error) { toast(error.message); }
  finally { mhBusy = false; renderMihomoCandidates(); }
}

function renderMihomoNodes() {
  const query = document.getElementById('mh-node-search').value.trim().toLowerCase();
  const nodes = mhRuntime.nodes.filter(n => (n.name + ' ' + n.node_type).toLowerCase().includes(query));
  document.getElementById('mh-nodes').innerHTML = nodes.slice(0,300).map(n => {
    const unavailable=typeof componentNodeUnavailableReason==='function'?componentNodeUnavailableReason(n):'';
    return (
    '<tr><td>' + esc(n.name) + '</td><td>' + esc(n.node_type) + '</td><td>' + esc(n.provider) + '</td><td>' +
    esc(unavailable || mihomoNodeDelay(n,'未通过')) + '</td><td><button class="sec sm" data-name="' +
    esc(n.name) + '" '+(unavailable?'disabled ':'')+'data-command="testMihomoNode(this)">测试</button></td></tr>');}
  ).join('') || '<tr><td colspan="5" class="muted">暂无匹配节点。保存订阅后选择“立即更新”。</td></tr>';
  if (nodes.length > 300) document.getElementById('mh-nodes').innerHTML += '<tr><td colspan="5">共 ' + nodes.length + ' 项，显示前 300 项，可搜索其他节点。</td></tr>';
}

async function mihomoControl(path, body) {
  const r = await apiFetch(path, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d = await r.json();
  if (!r.ok || !d.ok) throw new Error(d.error || '操作失败');
  return d;
}

async function refreshMihomoProvider(button) {
  if(typeof componentRequireBase==='function'&&!componentRequireBase())return;
  const name = button.dataset.name;
  button.disabled = true;
  button.textContent = '更新中…';
  try {
    // Save edits first, without exposing the subscription URL in status messages.
    if (!await saveMihomoSettings(true)) return;
    const d = await mihomoControl('/api/mihomo/provider/update', {name});
    acceptMihomoRuntime(d.runtime);
    toast('订阅已更新');
  } catch (error) { toast(error.message); document.getElementById('mh-runtime-error').textContent = error.message; }
  finally { button.disabled = false; button.textContent = '立即更新'; }
}

async function testMihomoNode(button) {
  if(typeof componentRequireBase==='function'&&!componentRequireBase())return;
  if(typeof componentNodeAvailable==='function'&&!componentNodeAvailable(button.dataset.name)){toast(componentNodeUnavailableReason(button.dataset.name));return;}
  button.disabled = true;
  button.textContent = '测试中…';
  try {
    const d = await mihomoControl('/api/mihomo/delay', {name:button.dataset.name});
    if(d.result_omitted){if(d.runtime)acceptMihomoRuntime(d.runtime);toast('测试完成，节点状态已刷新，详细结果未保留');return;}
    toast(button.dataset.name + ' · HTTPS 连通 ' + d.delay_ms + ' ms');
    const node = mhRuntime.nodes.find(n => n.name === button.dataset.name);
    if (node) { node.delay_ms = d.delay_ms; node.alive = true; }
    renderMihomoNodes();
    renderMihomoCandidates();
  } catch (error) { toast('测试未通过：' + error.message); }
  finally { button.disabled = typeof componentNodeAvailable==='function'&&!componentNodeAvailable(button.dataset.name); button.textContent = '测试'; }
}

async function testMihomoGroup() {
  const button = document.getElementById('mh-test-group');
  button.dataset.name = mhSelectedGroup;
  await testMihomoNode(button);
  button.textContent = '测试当前出口';
}

async function testMihomoGroupAll() {
  const button = document.getElementById('mh-test-group-all');
  if (!mhSelectedGroup || (button && button.disabled)) return;
  if (typeof componentRequireBase === 'function' && !componentRequireBase()) return;
  if (button) { button.disabled = true; button.textContent = '测速中…'; }
  try {
    const d = await mihomoControl('/api/mihomo/group/test', {group: mhSelectedGroup});
    const delays = d.delays && typeof d.delays === 'object' ? d.delays : {};
    let okCount = 0;
    for (const node of mhRuntime.nodes) {
      if (Object.prototype.hasOwnProperty.call(delays, node.name)) {
        const ms = Number(delays[node.name]);
        if (Number.isFinite(ms) && ms > 0) { node.delay_ms = ms; node.alive = true; okCount++; }
        else { node.alive = false; }
      }
    }
    renderMihomoCandidates();
    renderMihomoNodes();
    toast(mhSelectedGroup + ' 批量测速完成（' + okCount + ' 个可用）');
  } catch (error) { toast('批量测速失败：' + error.message); }
  finally { if (button) { button.disabled = false; button.textContent = '批量测速'; } }
}

async function saveAdRulesSchedule() {
  const url = (document.getElementById('ad-rules-url')?.value || '').trim();
  const useProxy = !!document.getElementById('ad-rules-use-proxy')?.checked;
  const autoUpdate = !!document.getElementById('ad-rules-auto-update')?.checked;
  const hours = Number(document.getElementById('ad-rules-hours')?.value) || 24;
  try {
    const d = await mihomoControl('/api/mihomo/settings/patch', {
      ad_rules_source_url: url,
      ad_rules_use_proxy: useProxy,
      ad_rules_auto_update: autoUpdate,
      ad_rules_update_interval_hours: hours
    });
    if (d.settings) {
      for (const k of ['ad_rules_source_url','ad_rules_use_proxy','ad_rules_auto_update','ad_rules_update_interval_hours']) {
        if (mihomoSettings) mihomoSettings[k] = d.settings[k];
        if (mhSavedSettings) mhSavedSettings[k] = d.settings[k];
      }
    }
    toast('更新计划已保存');
  } catch (error) { toast(error.message || '保存失败'); }
}

function renderMihomoDns(dns) {
  document.getElementById('mh-dns-mode').value = dns.enhanced_mode || 'redir-host';
  document.getElementById('mh-dns-respect-rules').checked = !!dns.respect_rules;
  for (const [id,key] of [['nameserver','nameserver'],['bootstrap','default_nameserver'],['proxy-server','proxy_server_nameserver'],['fallback','fallback']]) {
    document.getElementById('mh-dns-' + id).value = (dns[key] || []).join('\n');
  }
}

function readMihomoDns() {
  const dns = {enhanced_mode:document.getElementById('mh-dns-mode').value, respect_rules:document.getElementById('mh-dns-respect-rules').checked};
  for (const [id,key] of [['nameserver','nameserver'],['bootstrap','default_nameserver'],['proxy-server','proxy_server_nameserver'],['fallback','fallback']]) {
    dns[key] = document.getElementById('mh-dns-' + id).value.split(/\n/).map(v => v.trim()).filter(Boolean);
  }
  return dns;
}

let mhBlockingDraft = {enabled:false, entries:[]};
let mhBlockingEditingId = null;
let mhBlockingBusy = false;
let mhTrafficRequest = 0;
let mhTrafficLoading = false;
let mhTrafficLastRequest = 0;

function renderMihomoBlocking(settings) {
  mhBlockingDraft = structuredClone(settings.blocking || {enabled:false, entries:[]});
  mhBlockingDraft.entries = mhBlockingDraft.entries || [];
  document.getElementById('mh-blocking-enabled').checked = !!mhBlockingDraft.enabled;
  document.getElementById('blocking-draft-status').textContent = '配置已同步';
  document.getElementById('blocking-error').textContent = '';
  cancelBlockingEdit();
  renderBlockingEntries();
}

function readMihomoBlockingSettings() {
  return {enabled:document.getElementById('mh-blocking-enabled').checked,entries:structuredClone(mhBlockingDraft.entries)};
}

function markBlockingDraft() {
  document.getElementById('blocking-draft-status').textContent = '存在未保存变更';
}

function updateBlockingMatchHelp() {
  const wildcard = document.getElementById('blocking-match-type').value === 'wildcard_domain';
  document.getElementById('blocking-target').placeholder = wildcard ? '*.example.com' : 'example.com';
  document.getElementById('blocking-match-help').textContent = wildcard
    ? '*.example.com 匹配任意层级子域名，不含 example.com。拦截主域名须另建精确规则。'
    : '精确匹配不含子域名。';
}

function cancelBlockingEdit() {
  mhBlockingEditingId = null;
  document.getElementById('blocking-target').value = '';
  document.getElementById('blocking-label').value = '';
  document.getElementById('blocking-match-type').value = 'exact_domain';
  document.getElementById('blocking-method').value = 'reject';
  document.getElementById('blocking-entry-submit').textContent = '添加到列表';
  document.getElementById('blocking-edit-cancel').hidden = true;
  updateBlockingMatchHelp();
}

function blockingEntryAction(button) {
  if(mhBlockingBusy)return;
  const entry = mhBlockingDraft.entries.find(item => item.id === button.dataset.id);
  if(!entry)return;
  if(button.dataset.operation === 'edit') {
    mhBlockingEditingId = entry.id;
    document.getElementById('blocking-target').value = entry.target;
    document.getElementById('blocking-label').value = entry.label || '';
    document.getElementById('blocking-match-type').value = entry.match_type;
    document.getElementById('blocking-method').value = entry.method;
    document.getElementById('blocking-entry-submit').textContent = '更新条目';
    document.getElementById('blocking-edit-cancel').hidden = false;
    updateBlockingMatchHelp();
    document.getElementById('blocking-target').focus();
  } else if(button.dataset.operation === 'remove') {
    mhBlockingDraft.entries = mhBlockingDraft.entries.filter(item => item.id !== entry.id);
    if(mhBlockingEditingId === entry.id)cancelBlockingEdit();
    markBlockingDraft();
    renderBlockingEntries();
  } else if(button.dataset.operation === 'toggle') {
    entry.enabled = !entry.enabled;
    markBlockingDraft();
    renderBlockingEntries();
  }
}

function renderBlockingEntries() {
  const container = document.getElementById('blocking-entries');
  container.replaceChildren();
  const query = document.getElementById('blocking-search').value.trim().toLowerCase();
  const entries = mhBlockingDraft.entries.filter(entry => (entry.target + ' ' + (entry.label || '')).toLowerCase().includes(query));
  const methods = {reject:'拒绝连接',reject_drop:'丢弃连接',dns_zero:'DNS 归零'};
  document.getElementById('blocking-count').textContent = mhBlockingDraft.entries.length;
  for(const entry of entries) {
    const row = document.createElement('tr');
    const state = document.createElement('td');
    const toggle = document.createElement('button');
    toggle.type = 'button';toggle.className = 'sec sm';toggle.textContent = entry.enabled ? '已启用' : '已停用';
    toggle.setAttribute('aria-label',(entry.enabled ? '停用 ' : '启用 ') + entry.target);
    toggle.setAttribute('aria-pressed',String(!!entry.enabled));
    toggle.dataset.id = entry.id;toggle.dataset.operation = 'toggle';toggle.dataset.command = 'blockingEntryAction(this)';
    toggle.disabled = mhBlockingBusy;state.append(toggle);
    const target = document.createElement('td');
    const domain = document.createElement('strong');domain.className = 'mono';domain.textContent = entry.target;target.append(domain);
    if(entry.label) {const label=document.createElement('div');label.className='muted mh-caption';label.textContent=entry.label;target.append(label);}
    const match = document.createElement('td');match.textContent = entry.match_type === 'wildcard_domain' ? '泛域名' : '精确域名';
    const method = document.createElement('td');method.textContent = methods[entry.method] || entry.method;
    const actions = document.createElement('td');
    const buttons = document.createElement('div');buttons.className='btn-row';
    for(const [operation,label] of [['edit','编辑'],['remove','删除']]) {
      const button=document.createElement('button');button.type='button';button.className=operation==='remove'?'danger sm':'sec sm';button.textContent=label;
      button.dataset.id=entry.id;button.dataset.operation=operation;button.dataset.command='blockingEntryAction(this)';button.disabled=mhBlockingBusy;
      button.setAttribute('aria-label',label + ' ' + entry.target);buttons.append(button);
    }
    actions.append(buttons);row.append(state,target,match,method,actions);container.append(row);
  }
  if(!entries.length) {const row=document.createElement('tr'),cell=document.createElement('td');cell.colSpan=5;cell.className='muted';cell.textContent=query?'没有匹配条目':'尚未添加拦截域名';row.append(cell);container.append(row);}
}

function submitBlockingEntry(event) {
  event.preventDefault();
  if(mhBlockingBusy)return;
  const error=document.getElementById('blocking-error');error.textContent='';
  try {
    const match_type=document.getElementById('blocking-match-type').value;
    const target=document.getElementById('blocking-target').value.trim().toLowerCase();
    const label=document.getElementById('blocking-label').value.trim();
    if(!['exact_domain','wildcard_domain'].includes(match_type))throw new Error('当前核心不支持完整 URL 拦截。');
    const host=match_type==='wildcard_domain'?target.slice(2):target;
    if(match_type==='wildcard_domain'&&!target.startsWith('*.'))throw new Error('泛域名请使用 *.example.com 格式。');
    if(!host||target.length>253||!host.includes('.')||!host.split('.').every(part=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)))throw new Error('请输入有效域名，不含协议、端口、路径或空格；中文域名请先转为 Punycode。');
    if(label.length>120||/[\u0000-\u001f\u007f]/.test(label))throw new Error('备注不能超过 120 个字符或含控制字符。');
    if(mhBlockingDraft.entries.some(entry=>entry.id!==mhBlockingEditingId&&entry.match_type===match_type&&entry.target===target))throw new Error('已存在相同域名及匹配类型，请编辑原条目。');
    const existing=mhBlockingDraft.entries.find(entry=>entry.id===mhBlockingEditingId);
    if(!existing&&mhBlockingDraft.entries.length>=512)throw new Error('最多可保存 512 条拦截规则。');
    const random=new Uint8Array(16);if(!existing)crypto.getRandomValues(random);
    const entry={id:existing?.id||Array.from(random,n=>n.toString(16).padStart(2,'0')).join(''),label,enabled:existing?existing.enabled:true,match_type,target,method:document.getElementById('blocking-method').value};
    if(existing)mhBlockingDraft.entries=mhBlockingDraft.entries.map(item=>item.id===existing.id?entry:item);else mhBlockingDraft.entries.push(entry);
    cancelBlockingEdit();markBlockingDraft();renderBlockingEntries();
  } catch(e) {error.textContent=e.message;}
}

async function saveBlockingSettings() {
  if(mhBlockingBusy)return;
  mhBlockingBusy=true;document.getElementById('blocking-save').disabled=true;document.getElementById('blocking-error').textContent='';
  for(const input of document.querySelectorAll('#blocking-entry-form input,#blocking-entry-form select,#blocking-entry-form button'))input.disabled=true;
  document.getElementById('mh-blocking-enabled').disabled=true;renderBlockingEntries();
  try {
    const d=await mihomoControl('/api/mihomo/settings/patch',{blocking:readMihomoBlockingSettings()});
    mihomoSettings.blocking=structuredClone(d.settings.blocking);
    if(mhSavedSettings)mhSavedSettings.blocking=structuredClone(d.settings.blocking);
    renderMihomoBlocking(d.settings);renderMihomoStatus(d.status);
    toast('拦截设置已保存，新连接生效');
  } catch(e) {document.getElementById('blocking-error').textContent=e.message;document.getElementById('blocking-draft-status').textContent='保存失败，变更尚未应用';}
  finally {
    mhBlockingBusy=false;document.getElementById('blocking-save').disabled=false;document.getElementById('mh-blocking-enabled').disabled=false;
    for(const input of document.querySelectorAll('#blocking-entry-form input,#blocking-entry-form select,#blocking-entry-form button'))input.disabled=false;
    renderBlockingEntries();
  }
}

function fmtTrafficBytes(value) {
  const n=Number(value);if(!Number.isFinite(n)||n<0)return '—';
  if(n<1024)return Math.round(n)+' B';
  const index=Math.min(4,Math.floor(Math.log(n)/Math.log(1024)));
  return (n/1024**index).toFixed(index===1?1:2)+' '+['B','KiB','MiB','GiB','TiB'][index];
}

function trafficDate(value,withTime=false) {
  if(!Number.isFinite(Number(value))||!value)return '—';
  return new Date(value*1000).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',...(withTime?{hour:'2-digit',minute:'2-digit'}:{})});
}

function currentTrafficMonth() {
  return new Date(Date.now()+8*3600*1000).toISOString().slice(0,7);
}

function updateTrafficMonths(months,selected) {
  const select=document.getElementById('traffic-month');
  const wanted=selected||select.value||currentTrafficMonth();
  const available=[...new Set([currentTrafficMonth(),wanted,...(months||[])].filter(month=>/^\d{4}-(0[1-9]|1[0-2])$/.test(month)))].sort().reverse();
  select.replaceChildren();
  for(const month of available) {const option=document.createElement('option');option.value=month;option.textContent=month+(month===currentTrafficMonth()?' · 本月':'');option.selected=month===wanted;select.append(option);}
}

function renderTrafficSummary(data) {
  data=data&&typeof data==='object'?data:{};
  document.getElementById('traffic-error').textContent=data.storage_error?'统计保存失败，重启后可能丢失。'+(typeof data.storage_error==='string'?' '+data.storage_error.slice(0,240):''):'';
  document.getElementById('traffic-proxy-scope').textContent=typeof data.proxy_description==='string'?data.proxy_description:'统计代理节点连接，不含 DIRECT。';
  const unavailable=data.proxy_counter_available===false;
  document.getElementById('traffic-proxy-availability').hidden=!unavailable;
  document.getElementById('traffic-proxy-availability').textContent=unavailable?'代理计数暂不可用，保留已采集数据。':'';
  updateTrafficMonths(data.months,data.month||document.getElementById('traffic-month').value);
  for(const kind of ['proxy','wan']) {
    const values=data[kind];
    const upload=Number(values?.upload_bytes),download=Number(values?.download_bytes);
    const valid=!!values&&Number.isFinite(upload)&&Number.isFinite(download)&&upload>=0&&download>=0&&!(values.coverage_seconds===0&&upload+download===0);
    document.getElementById('traffic-'+kind+'-total').textContent=valid?fmtTrafficBytes(Number(values.total_bytes)||upload+download):'—';
    let up=0,down=0;
    if(valid&&upload+download>0){up=upload/(upload+download)*100;down=100-up;}
    for(const direction of ['upload','download']) {
      const percent=direction==='upload'?up:down;
      document.getElementById('traffic-'+kind+'-'+direction).textContent=valid?fmtTrafficBytes(direction==='upload'?upload:download):'—';
      document.getElementById('traffic-'+kind+'-'+direction+'-percent').textContent=valid?percent.toFixed(1)+'%':'—';
    }
    const chart=document.getElementById('traffic-'+kind+'-chart');
    chart.querySelector('.traffic-ratio-up').style.width=up+'%';chart.querySelector('.traffic-ratio-down').style.width=down+'%';
    chart.setAttribute('aria-label',valid?'上传 '+up.toFixed(1)+'%，下载 '+down.toFixed(1)+'%':'暂无采样数据');
  }
  document.getElementById('traffic-range').textContent=data.start_unix&&data.end_unix?trafficDate(data.start_unix)+' — '+trafficDate(Math.max(data.start_unix,data.end_unix-1)):'等待采样';
  document.getElementById('traffic-status').textContent=!data.last_sample_unix?'等待首次采样。':(data.partial?'本周期记录不完整，仅显示已记录用量。':'显示本周期已记录用量。')+' 最近采样 '+trafficDate(data.last_sample_unix,true)+'。';
  document.getElementById('traffic-since').textContent=data.observed_since_unix?'统计始于 '+trafficDate(data.observed_since_unix,true)+'；历史记录保存在设备中。':'暂无历史记录。';
}

async function loadTrafficStats(force=false) {
  if(document.hidden||window.securityNavigationPending)return;
  if(!force&&(mhTrafficLoading||Date.now()-mhTrafficLastRequest<30000))return;
  if(!force&&!readRetryReady('/api/traffic'))return;
  const request=++mhTrafficRequest;mhTrafficLoading=true;mhTrafficLastRequest=Date.now();
  const pane=document.querySelector('[data-mh-pane=traffic]');pane.setAttribute('aria-busy','true');
  const period=document.getElementById('traffic-period').value;
  if(!document.getElementById('traffic-month').options.length)updateTrafficMonths([]);
  const month=document.getElementById('traffic-month').value;
  document.getElementById('traffic-month').disabled=period!=='month';
  document.getElementById('traffic-error').textContent='';
  try {
    const r=await apiFetch('/api/traffic?period='+encodeURIComponent(period)+(period==='month'?'&month='+encodeURIComponent(month):''));
    const raw=await r.json();
    if(!r.ok||raw?.ok===false)throw new Error(raw?.error||'获取流量统计失败');
    if(request!==mhTrafficRequest)return;
    renderTrafficSummary(raw&&typeof raw==='object'&&Object.prototype.hasOwnProperty.call(raw,'traffic')?{...(raw.traffic||{}),storage_error:raw.storage_error??raw.traffic?.storage_error}:raw);
  } catch(e) {if(request===mhTrafficRequest){document.getElementById('traffic-error').textContent=e.message;document.getElementById('traffic-status').textContent='获取失败，当前显示上次获取结果。';}}
  finally {if(request===mhTrafficRequest){mhTrafficLoading=false;pane.setAttribute('aria-busy','false');}}
}

function renderMihomoPolicyEditor(settings) {
  mhPolicyBase = (settings.proxy_groups || []).map(g => ({...structuredClone(g), imported:false})).concat((settings.imported_proxy_groups || []).map(g => ({...structuredClone(g), imported:true})));
  document.getElementById('mh-proxy-groups').innerHTML = mhPolicyBase.map((g,i) =>
    '<div class="mh-group-row" data-index="' + i + '"><input data-field="name" type="text" aria-label="策略组名称" maxlength="64" value="' + esc(g.name) + '" ' + (g.imported ? 'readonly' : '') + '>' +
    '<select data-field="group_type" aria-label="策略组类型">' + [['select','手动选择'],['url-test','自动测速'],['fallback','故障切换'],['load-balance','负载均衡']].map(([v,label]) => '<option value="' + v + '" ' + (v === g.group_type ? 'selected' : '') + '>' + label + '</option>').join('') + '</select>' +
    '<input data-field="filter" type="text" aria-label="节点筛选正则" placeholder="节点筛选正则，例如 港|HK" value="' + esc(g.filter || '') + '">' +
    '<button class="sec sm" data-command="removeMihomoPolicy(' + i + ')" title="' + (g.imported ? '此组跟随模板更新' : '移除本地组；同名模板组会自动恢复') + '">' + (g.imported ? '模板' : '移除覆盖') + '</button></div>'
  ).join('');
}

function readMihomoPolicyEditor() {
  return [...document.querySelectorAll('.mh-group-row')].flatMap(row => {
    const original = mhPolicyBase[Number(row.dataset.index)];
    const group = {name:row.querySelector('[data-field="name"]').value.trim(),group_type:row.querySelector('[data-field="group_type"]').value,filter:row.querySelector('[data-field="filter"]').value.trim(),members:original.members || []};
    if (!group.name) return [];
    if (original.imported && group.group_type === original.group_type && group.filter === (original.filter || '')) return [];
    return [group];
  });
}

function removeMihomoPolicy(index) {
  const original = mhPolicyBase[index];
  if (original.imported) { toast('模板组随规则更新，修改类型或筛选后保存为本地配置'); return; }
  const settings = readMihomoSettings();
  settings.proxy_groups = settings.proxy_groups.filter(g => g.name !== original.name);
  renderMihomoSettings(settings);
  toast('本地组已移除，保存后恢复同名模板组');
}
