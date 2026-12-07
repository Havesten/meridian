'use strict';
let mihomoSettings = null;
let quanxUpdating = false;
let refreshTimer = null;
let refreshLoading = false;
let managementToken = '';
let managementLoading = null;
let accessSettings = null;
let accessAuth = null;
let accessCaptcha = null;
let accessBusy = false;
let pendingCaptchaResult = null;
let passwordBusy = false;
let lastCoreTraffic = null;
let projectVersion = null;
let projectVersionLoading = null;
let projectReleaseLoading = false;
const element = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtSpeed = value => { if (!Number.isFinite(value)) return '—'; const n=Math.max(0,value);return n<1024?Math.round(n)+' B/s':n<1048576?(n/1024).toFixed(1)+' KB/s':(n/1048576).toFixed(2)+' MB/s'; };
const fmtTime = value => {const n=Math.max(0,Number(value)||0),d=Math.floor(n/86400),h=Math.floor(n%86400/3600),m=Math.floor(n%3600/60);return (d?d+' 天 ':'')+(h?h+' 小时 ':'')+m+' 分钟';};
function toast(text){const t=element('toast');t.textContent=text;t.style.display='block';clearTimeout(t._tm);t._tm=setTimeout(()=>t.style.display='none',3500);}
function showLogin(){if(!window.securityNavigationPending)location.replace('/__ENTRY_PATH__/');}
async function sessionToken(){if(managementToken)return managementToken;if(!managementLoading)managementLoading=(async()=>{const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store'});if(r.status===401){showLogin();throw new Error('登录已过期');}const d=await r.json();if(!r.ok||typeof d.csrf!=='string'||!/^[a-f0-9]{64}$/i.test(d.csrf))throw new Error('安全验证失败，请重新登录');managementToken=d.csrf;return managementToken;})().finally(()=>managementLoading=null);return managementLoading;}
async function apiFetch(url,options={}){
  const {allowReauthFailure,...provided}=options;
  const opts={credentials:'same-origin',cache:'no-store',...provided};
  if(opts.method&&opts.method!=='GET'){
    const token=await sessionToken();
    opts.headers={'Content-Type':'application/json',...opts.headers,'X-Management-Token':token};
    if(opts.body==null)opts.body='{}';
  }
  let response=await fetch(url,opts);
  const started=Date.now();
  while(response.status===202){
    const progress=await response.clone().json();
    if(!progress.pending||!/^[a-f0-9]{32}$/.test(progress.operation_id||''))break;
    if(Date.now()-started>300000)throw new Error('操作仍在后台执行。请稍后刷新，勿重复提交');
    await new Promise(resolve=>setTimeout(resolve,800));
    response=await fetch('/api/mihomo/operations?id='+progress.operation_id,{credentials:'same-origin',cache:'no-store'});
  }
  if(response.status===401&&!allowReauthFailure){managementToken='';showLogin();throw new Error('登录已过期，请重新登录');}
  return response;
}
function renderProjectVersion(version){
  if(typeof version!=='string'||!version.trim()||version.length>48||/[\x00-\x1f\x7f]/.test(version))throw new Error('版本信息无效');
  projectVersion=version.trim();
  element('project-version').textContent=projectVersion;
  element('project-footer-version').textContent=projectVersion;
}
async function loadProjectVersion(){
  if(projectVersion)return;
  if(projectVersionLoading)return projectVersionLoading;
  projectVersionLoading=(async()=>{
    try{
      const r=await apiFetch('/api/project/version');
      const d=await r.json();
      if(!r.ok||d.ok===false)throw new Error(d.error||'版本信息读取失败');
      renderProjectVersion(d.version);
      element('project-version-error').textContent='';
    }catch(e){element('project-version-error').textContent=e.message||'版本信息读取失败';}
  })().finally(()=>{projectVersionLoading=null;});
  return projectVersionLoading;
}
function projectReleaseUrl(value){
  if(typeof value!=='string')return null;
  try{
    const url=new URL(value);
    return url.protocol==='https:'&&url.hostname==='github.com'&&!url.port&&!url.username&&!url.password&&url.pathname.startsWith('/Havesten/meridian/releases/')?url.href:null;
  }catch(_){return null;}
}
async function checkProjectUpdates(){
  if(projectReleaseLoading)return;
  projectReleaseLoading=true;
  const button=element('project-check-updates'),status=element('project-update-status'),link=element('project-release-link');
  button.disabled=true;button.textContent='检查中…';
  status.textContent='正在检查更新…';
  element('project-update-checked').textContent='';link.hidden=true;link.removeAttribute('href');
  try{
    const r=await apiFetch('/api/project/releases/latest');
    const d=await r.json();
    if(!r.ok||d.ok===false)throw new Error(d.error||'更新检查失败，请稍后重试');
    if(d.current_version)renderProjectVersion(d.current_version);
    if(d.latest_version===null||d.no_release){status.textContent='暂无发布版本。';}
    else if(typeof d.latest_version==='string'&&d.latest_version.length<=80){
      status.textContent=d.update_available?'新版本 '+d.latest_version+' 已发布。':'当前无需更新。GitHub 最新版本：'+d.latest_version+'。';
      const releaseUrl=projectReleaseUrl(d.release_url);
      if(releaseUrl){link.href=releaseUrl;link.hidden=false;}
    }else{throw new Error('发布信息无效');}
    const checked=Number(d.checked_at);
    if(Number.isFinite(checked)&&checked>0)element('project-update-checked').textContent='上次检查：'+new Date(checked*1000).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'});
  }catch(e){status.textContent=e.message||'更新检查失败，请稍后重试';}
  finally{projectReleaseLoading=false;button.disabled=false;button.textContent='检查更新';}
}
function renderMihomoStatus(status) {
  const badge = document.getElementById('mihomo-status');
  const error = document.getElementById('mihomo-error');
  if (!badge || !status) return;
  if (status.running) {
    badge.textContent = '运行中 · PID ' + (status.pid || '-');
    badge.className = 'badge ok';
  } else if (!status.binary_path || !status.binary_path.trim()) {
    badge.textContent = '未设置';
    badge.className = 'badge warn';
  } else if (!status.binary_found) {
    badge.textContent = '程序文件不存在';
    badge.className = 'badge warn';
  } else {
    badge.textContent = status.enabled ? '已启用 · 未运行' : '已停止';
    badge.className = status.enabled ? 'badge warn' : 'badge';
  }
  error.textContent = status.last_error || '';
  error.title = status.last_error || '';
  updateMihomoOverview(status);
  renderMihomoLanInterfaces(status);
  const qxStatus = document.getElementById('mh-quanx-status');
  if (qxStatus && !quanxUpdating) {
    if (status.quanx_last_error) {
      qxStatus.textContent = '规则更新失败：' + status.quanx_last_error;
      qxStatus.style.color = 'var(--err)';
    } else if (status.quanx_last_update_unix) {
      const updated = new Date(status.quanx_last_update_unix * 1000).toLocaleString();
      qxStatus.textContent = '上次更新 ' + updated + ' · 已导入 ' + status.quanx_imported_rule_count + ' 条 · 跳过 ' + status.quanx_skipped_rule_count + ' 条';
      qxStatus.style.color = '';
    } else {
      qxStatus.textContent = '尚未更新';
      qxStatus.style.color = '';
    }
  }
}

function renderMihomoSettings(s) {
  mihomoSettings = s;
  document.getElementById('proxy-entry').textContent =
    (s.mixed_port || 2335) + ' · HTTP / SOCKS5';
  const policyOptions = [
    {value:'PROXY',label:'代理订阅'},
    {value:'DIRECT',label:'直连'},
    {value:'REJECT',label:'拒绝'},
    {value:'REJECT-DROP',label:'丢弃'}
  ].concat((s.proxy_groups || []).concat(s.imported_proxy_groups || []).map(g => ({value:g.name,label:g.name})));
  const policyHtml = selected => policyOptions.map(p =>
    '<option value="' + esc(p.value) + '" ' + (selected===p.value?'selected':'') + '>' + esc(p.label) + '</option>'
  ).join('');
  document.getElementById('mh-binary').value = s.binary_path || '';
  const repositoryLink = document.getElementById('mh-binary-repository');
  const binaryHelp = document.getElementById('mh-binary-help');
  const binaryUnset = !(s.binary_path || '').trim();
  if (repositoryLink) repositoryLink.hidden = !binaryUnset;
  if (binaryHelp) binaryHelp.hidden = !binaryUnset;
  document.getElementById('mh-data-dir').value = s.data_dir || '';
  document.getElementById('mh-lan-interface').value = typeof s.lan_interface === 'string' ? s.lan_interface : '';
  document.getElementById('mh-quanx-url').value = s.quanx_config_url || '';
  document.getElementById('mh-quanx-hours').value = s.quanx_update_interval_hours || 24;
  document.getElementById('mh-download-proxy').value = s.download_proxy || '';
  document.getElementById('mh-default-policy').innerHTML = policyHtml(s.default_policy || 'PROXY');
  document.getElementById('mh-daily-time').value = s.daily_restart_time || '04:00';
  document.getElementById('mh-geo-hours').value = s.geo_update_interval_hours || 24;
  document.getElementById('mh-mixed-port').value = s.mixed_port || 2335;
  document.getElementById('mh-redir-port').value = s.redir_port || 12346;
  document.getElementById('mh-dns-port').value = s.dns_port || 15354;
  renderMihomoDns(s.dns || {});
  document.getElementById('mh-enabled').checked = !!s.enabled;
  document.getElementById('mh-quanx-enabled').checked = !!s.quanx_auto_update;
  document.getElementById('mh-daily-enabled').checked = !!s.daily_restart_enabled;
  document.getElementById('mh-geo-enabled').checked = !!s.geo_auto_update;
  document.getElementById('mh-cn-direct').checked = !!s.route_cn_direct;
  document.getElementById('mh-redirect-enabled').checked = !!s.redirect_enabled;
  document.getElementById('mh-proxy-providers').innerHTML = (s.proxy_providers || []).map((p, i) =>
    '<div class="mh-provider-row mh-proxy-row">' +
    '<input data-field="name" type="text" maxlength="32" placeholder="订阅名称" value="' + esc(p.name) + '">' +
    '<input data-field="url" type="password" aria-label="订阅链接" autocomplete="off" placeholder="Clash / Mihomo 订阅地址" value="' + esc(p.url) + '">' +
    '<input data-field="update_interval_minutes" type="number" min="5" max="10080" title="更新间隔（分钟）" value="' + (Number(p.update_interval_minutes) || 360) + '">' +
    '<button class="sec sm" title="删除订阅" aria-label="删除订阅" data-command="removeMihomoProvider(\'proxy\',' + i + ')">×</button></div>'
  ).join('') || '<div class="muted">尚未添加订阅</div>';
  document.getElementById('mh-rule-providers').innerHTML = (s.rule_providers || []).map((r, i) =>
    '<div class="mh-rule-row mh-rule-provider-row">' +
    '<div class="mh-field"><div class="btn-row"><label class="switch"><input data-field="enabled" type="checkbox" '+(r.enabled!==false?'checked':'')+'><span></span><span class="sr-only">启用规则源 '+esc(r.name)+'</span></label><span>启用</span></div><input data-field="name" type="text" maxlength="32" placeholder="规则名称" value="' + esc(r.name) + '"></div>' +
    '<input data-field="url" type="text" placeholder="规则文件地址" value="' + esc(r.url) + '">' +
    '<select data-field="behavior" title="规则类型"><option value="domain" ' + (r.behavior==='domain'?'selected':'') + '>domain</option><option value="ipcidr" ' + (r.behavior==='ipcidr'?'selected':'') + '>ipcidr</option><option value="classical" ' + (r.behavior==='classical'?'selected':'') + '>classical</option></select>' +
    '<select data-field="format" title="文件格式"><option value="yaml" ' + (r.format==='yaml'?'selected':'') + '>YAML</option><option value="text" ' + (r.format==='text'?'selected':'') + '>Text</option><option value="mrs" ' + (r.format==='mrs'?'selected':'') + '>MRS</option></select>' +
    '<select data-field="policy" title="命中策略">' + policyHtml(r.policy || 'PROXY') + '</select>' +
    '<input data-field="update_interval_hours" type="number" min="1" max="168" title="更新间隔（小时）" value="' + (Number(r.update_interval_hours) || 24) + '">' +
    '<button class="sec sm" title="删除规则源" aria-label="删除规则源" data-command="removeMihomoProvider(\'rule\',' + i + ')">×</button></div>'
  ).join('') || '<div class="muted">尚未添加规则源</div>';
  renderMihomoPolicyEditor(s);
  renderMihomoBlocking(s);
  document.getElementById('mh-quanx-groups').textContent = (s.imported_proxy_groups || []).length
    ? 'QX 策略组：' + s.imported_proxy_groups.map(g => g.name).join('、')
    : '尚未从 QX 配置导入策略组';
}

async function loadMihomoSettings() {
  try {
    const r = await apiFetch('/api/mihomo');
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '读取代理设置失败');
    mhSavedSettings = structuredClone(d.settings);
    renderMihomoSettings(d.settings);
    renderMihomoStatus(d.status);
    loadMihomoRuntime();
  } catch (e) {
    document.getElementById('mihomo-error').textContent = e.message || '读取代理设置失败';
  }
}

function readMihomoSettings() {
  const s = structuredClone(mihomoSettings || {});
  s.binary_path = document.getElementById('mh-binary').value.trim();
  s.data_dir = document.getElementById('mh-data-dir').value.trim();
  const lan = document.getElementById('mh-lan-interface').value.trim();
  if (lan || typeof mihomoSettings?.lan_interface === 'string') s.lan_interface = lan;
  else delete s.lan_interface;
  s.quanx_config_url = document.getElementById('mh-quanx-url').value.trim();
  s.quanx_update_interval_hours = Number(document.getElementById('mh-quanx-hours').value);
  s.download_proxy = document.getElementById('mh-download-proxy').value.trim();
  s.default_policy = document.getElementById('mh-default-policy').value;
  s.daily_restart_time = document.getElementById('mh-daily-time').value;
  s.geo_update_interval_hours = Number(document.getElementById('mh-geo-hours').value);
  s.mixed_port = Number(document.getElementById('mh-mixed-port').value);
  s.redir_port = Number(document.getElementById('mh-redir-port').value);
  s.dns_port = Number(document.getElementById('mh-dns-port').value);
  s.dns = readMihomoDns();
  const blocking = readMihomoBlockingSettings();
  if(mihomoSettings?.blocking !== undefined || blocking.enabled || blocking.entries.length)s.blocking = blocking;
  s.enabled = document.getElementById('mh-enabled').checked;
  s.quanx_auto_update = document.getElementById('mh-quanx-enabled').checked;
  s.daily_restart_enabled = document.getElementById('mh-daily-enabled').checked;
  s.geo_auto_update = document.getElementById('mh-geo-enabled').checked;
  s.route_cn_direct = document.getElementById('mh-cn-direct').checked;
  s.redirect_enabled = document.getElementById('mh-redirect-enabled').checked;
  s.proxy_providers = [...document.querySelectorAll('.mh-proxy-row')].map(row => ({
    name: row.querySelector('[data-field="name"]').value.trim(),
    url: row.querySelector('[data-field="url"]').value.trim(),
    update_interval_minutes: Number(row.querySelector('[data-field="update_interval_minutes"]').value)
  })).filter(p => p.name || p.url);
  s.proxy_groups = readMihomoPolicyEditor();
  s.rule_providers = [...document.querySelectorAll('.mh-rule-provider-row')].map(row => ({
    enabled: row.querySelector('[data-field="enabled"]').checked,
    name: row.querySelector('[data-field="name"]').value.trim(),
    url: row.querySelector('[data-field="url"]').value.trim(),
    behavior: row.querySelector('[data-field="behavior"]').value,
    format: row.querySelector('[data-field="format"]').value,
    policy: row.querySelector('[data-field="policy"]').value,
    update_interval_hours: Number(row.querySelector('[data-field="update_interval_hours"]').value)
  })).filter(p => p.name || p.url);
  return s;
}

function sameMihomoSettingValue(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length &&
      a.every((value, index) => sameMihomoSettingValue(value, b[index]));
  }
  const keys = Object.keys(a).sort(), otherKeys = Object.keys(b).sort();
  return keys.length === otherKeys.length && keys.every((key, index) =>
    key === otherKeys[index] && sameMihomoSettingValue(a[key], b[key]));
}

async function saveMihomoSettings(silent=false) {
  const settings = readMihomoSettings();
  if (settings.lan_interface !== undefined && !validMihomoLanInterface(settings.lan_interface)) {
    const message = '请填写有效的 LAN 接管接口（1–15 位字母、数字、下划线、连字符或点，且以字母、数字或下划线开头，不能为 lo）';
    document.getElementById('mihomo-error').textContent = message;
    if (!silent) toast(message);
    document.getElementById('mh-lan-interface').focus();
    return false;
  }
  const patch = Object.fromEntries(Object.entries(settings).filter(([key,value]) =>
    key !== 'imported_proxy_groups' && !sameMihomoSettingValue(value, mhSavedSettings?.[key])));
  if (!Object.keys(patch).length) { if (!silent) toast('设置没有变化'); return true; }
  const r = await apiFetch('/api/mihomo/settings/patch', {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(patch)
  });
  const d = await r.json();
  if (r.ok && d.ok) {
    mhSavedSettings = structuredClone(d.settings);
    renderMihomoSettings(d.settings);
    renderMihomoStatus(d.status);
    loadMihomoRuntime();
    if (!silent) toast(d.status && d.status.binary_found ? '设置已保存，配置校验通过' : '设置已保存。配置 Mihomo 程序路径后即可校验并启动');
    return true;
  }
  document.getElementById('mihomo-error').textContent = d.error || '保存代理设置失败';
  if (!silent) toast(d.error || '保存代理设置失败');
  return false;
}

async function updateQuanxRules() {
  if (quanxUpdating) return;
  quanxUpdating = true;
  const status = document.getElementById('mh-quanx-status');
  try {
    if (!await saveMihomoSettings(true)) return;
    status.textContent = '正在下载并校验分流规则…';
    status.style.color = '';
    const r = await apiFetch('/api/mihomo/quanx/update', {method:'POST'});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '更新 QX 分流失败');
    quanxUpdating = false;
    mhSavedSettings = structuredClone(d.settings);
    renderMihomoSettings(d.settings);
    renderMihomoStatus(d.status);
    loadMihomoRuntime();
    toast('Quantumult X 分流规则已更新');
  } catch (e) {
    status.textContent = e.message || '更新 QX 分流失败';
    status.style.color = 'var(--err)';
  } finally {
    quanxUpdating = false;
  }
}

async function mihomoAction(action) {
  if ((action === 'start' || action === 'restart') && !await saveMihomoSettings(true)) return;
  const r = await apiFetch('/api/mihomo/action', {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({action})
  });
  const d = await r.json();
  if (r.ok && d.ok) {
    if (d.status) renderMihomoStatus(d.status);
    await loadMihomoSettings();
    toast(action === 'stop' ? 'Mihomo 已停止' : (action === 'restart' ? 'Mihomo 已重启' : 'Mihomo 已启动'));
  } else {
    document.getElementById('mihomo-error').textContent = d.error || 'Mihomo 操作失败';
    toast(d.error || 'Mihomo 操作失败');
  }
}

function addMihomoProxyProvider() {
  const s = readMihomoSettings();
  s.proxy_providers.push({name:'sub_' + (s.proxy_providers.length + 1),url:'',update_interval_minutes:360});
  renderMihomoSettings(s);
}
function addMihomoRuleProvider() {
  const s = readMihomoSettings();
  s.rule_providers.push({enabled:true,name:'rules_' + (s.rule_providers.length + 1),url:'',behavior:'classical',format:'yaml',policy:'PROXY',update_interval_hours:24});
  renderMihomoSettings(s);
}
function addMihomoGroup() {
  const s = readMihomoSettings();
  s.proxy_groups.push({name:'策略组_' + (s.proxy_groups.length + 1),group_type:'select',filter:'',members:[]});
  renderMihomoSettings(s);
}
function removeMihomoGroup(index) {
  const s = readMihomoSettings();
  s.proxy_groups.splice(index, 1);
  renderMihomoSettings(s);
}
function removeMihomoProvider(kind, index) {
  const s = readMihomoSettings();
  if (kind === 'proxy') s.proxy_providers.splice(index, 1);
  else s.rule_providers.splice(index, 1);
  renderMihomoSettings(s);
}

function renderCoreTraffic(data) {
  const traffic=data.traffic || data;
  let upload=traffic.upload ?? traffic.upload_speed ?? traffic.up;
  let download=traffic.download ?? traffic.download_speed ?? traffic.down;
  if(Number.isFinite(traffic.upload_total)&&Number.isFinite(traffic.download_total)){
    const now=Date.now();
    if(lastCoreTraffic && now>lastCoreTraffic.time && traffic.upload_total>=lastCoreTraffic.upload && traffic.download_total>=lastCoreTraffic.download){
      const elapsed=(now-lastCoreTraffic.time)/1000;
      upload=(traffic.upload_total-lastCoreTraffic.upload)/elapsed;
      download=(traffic.download_total-lastCoreTraffic.download)/elapsed;
    }
    lastCoreTraffic={time:now,upload:traffic.upload_total,download:traffic.download_total};
  }
  if(Number.isFinite(upload)||Number.isFinite(download)) {
    element('s-download').textContent='↓ '+fmtSpeed(download);
    element('s-upload').textContent='上传 '+fmtSpeed(upload);
  }
  if(Number.isFinite(traffic.connections))element('s-conns').textContent=traffic.connections;
  const version=traffic.version||data.version;if(version)element('overview-version').textContent='Mihomo '+version;
}

async function refresh() {
  if(refreshLoading||document.hidden||window.securityNavigationPending)return;
  refreshLoading=true;
  try {
    const r=await apiFetch('/api/status');
    const s=await r.json();
    if(!r.ok)throw new Error(s.error||'状态读取失败');
    const cpu=Number(s.sys_cpu_percent),memory=Number(s.sys_mem_percent);
    element('s-cpu').textContent=Number.isFinite(cpu)?cpu.toFixed(1)+'%':'—';
    element('s-mem').textContent=Number.isFinite(memory)?memory.toFixed(1)+'%':'—';
    element('bar-cpu').style.width=Math.max(0,Math.min(100,cpu||0))+'%';
    element('bar-mem').style.width=Math.max(0,Math.min(100,memory||0))+'%';
    element('s-mem-sub').textContent=s.sys_mem_total_kb?'已用 '+Math.round(s.sys_mem_used_kb/1024)+' / 系统总量 '+Math.round(s.sys_mem_total_kb/1024)+' MiB':'已用 / 系统总量';
    const physical=Number(s.sys_mem_physical_kb),reserved=Number(s.sys_mem_reserved_kb);
    element('s-mem-hardware').textContent=physical>0&&Number.isFinite(physical)?'硬件 '+(physical/1048576).toFixed(2)+' GiB'+(s.sys_mem_reserved_kb!=null&&reserved>=0&&Number.isFinite(reserved)?' · 预留 '+Math.round(reserved/1024)+' MiB':''):'硬件预留不计入系统总量';
    element('s-rss').textContent=s.rss_kb?(s.rss_kb/1024).toFixed(1)+' MiB':'—';
    element('s-up-time').textContent=fmtTime(s.uptime_secs);
    element('default-pw-warn').hidden=!s.is_default_password;
    if(s.mihomo)renderMihomoStatus(s.mihomo);
    if(s.traffic)renderCoreTraffic(s);
    element('refresh-status').textContent='最近同步 '+new Date().toLocaleTimeString();
  }catch(error){element('refresh-status').textContent=error.message||'连接中断，正在等待下次同步';}
  finally{refreshLoading=false;}
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme',theme);
  const label=theme==='light'?'深色模式':'浅色模式';
  const text=element('theme-label');if(text)text.textContent=label;
  try{localStorage.setItem('meridian_theme',theme);}catch(_){}
}
function toggleTheme(){applyTheme(document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark');}
function toggleSidebar(force){document.body.classList.toggle('sidebar-open',typeof force==='boolean'?force:!document.body.classList.contains('sidebar-open'));}

async function doLogout(){try{await apiFetch('/api/auth/logout',{method:'POST'});}finally{managementToken='';showLogin();}}
function openPwModal(){for(const id of ['pw-old','pw-new','pw-new2'])element(id).value='';element('pw-err').textContent='';element('pw-modal').classList.add('open');element('pw-old').focus();}
function closePwModal(){element('pw-modal').classList.remove('open');for(const id of ['pw-old','pw-new','pw-new2'])element(id).value='';}
async function submitChangePw(){
  if(passwordBusy)return;
  const old_password=element('pw-old').value,new_password=element('pw-new').value,error=element('pw-err');error.textContent='';
  if(new_password.trim().length<12){error.textContent='新密码至少 12 位，并包含两类字符';return;}
  if(new_password!==element('pw-new2').value){error.textContent='两次输入的密码不一致';return;}
  passwordBusy=true;
  try{const captcha=await managementProof();const r=await apiFetch('/api/auth/password',{method:'POST',allowReauthFailure:true,body:JSON.stringify({old_password,new_password,captcha})});const d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'密码修改失败');closePwModal();showLogin();}catch(e){error.textContent=e.message;}finally{passwordBusy=false;}
}

function flattenAccess(data){return {...data.settings,...data.status,...data.access,...data};}
function renderAccessSettings(data){
  const s=flattenAccess(data);accessSettings=s;
  if(typeof s.csrf==='string')managementToken=s.csrf;
  const ssh=typeof s.ssh_wan_effective==='boolean'?s.ssh_wan_effective:!!s.ssh_wan_enabled;
  const proxy=typeof s.proxy_wan_effective==='boolean'?s.proxy_wan_effective:!!s.proxy_wan_enabled;
  const unavailable=s.available===false||!!s.last_error;
  element('access-ssh-enabled').checked=ssh;
  element('access-proxy-enabled').checked=proxy;
  element('access-ssh-enabled').disabled=unavailable;element('access-proxy-enabled').disabled=unavailable;
  element('access-save').disabled=unavailable;
  element('access-ssh-status').textContent='端口 '+(s.ssh_port||22)+' · '+(unavailable?'状态不可用':ssh?'公网已开启':'公网已关闭');
  element('access-proxy-status').textContent='端口 '+(s.proxy_port||mihomoSettings?.mixed_port||2335)+' · '+(unavailable?'状态不可用':proxy?'公网已开启':'公网已关闭');
  const publicState=s.https_public_enabled ?? securitySettings?.public_enabled;
  element('access-https-status').textContent=publicState===undefined?'HTTPS 面板独立配置；查看安全设置。':(publicState?'公网已开启':'公网已关闭')+' · HTTPS '+(s.https_port||securitySettings?.https_port||location.port||443);
  element('access-status').textContent=s.warning||s.message||(!(s.proxy_auth_ready??s.proxy_password_configured)?'开启公网代理前，会确认代理认证已生效。':'公网代理认证已就绪。');
  if(s.last_error)element('access-error').textContent=s.last_error;
}
async function loadAccessSettings(){
  element('access-error').textContent='';
  try{
    const [response,authResponse,securityResponse]=await Promise.all([apiFetch('/api/access'),apiFetch('/api/auth/config'),apiFetch('/api/security/settings')]);
    const [data,auth,security]=await Promise.all([response.json(),authResponse.json(),securityResponse.json()]);
    if(!response.ok||data.ok===false)throw new Error(data.error||'公网状态读取失败');
    accessAuth=auth;if(securityResponse.ok)securitySettings=security;
    renderAccessSettings(data);renderProxyAuth(mihomoSettings||{});
  }catch(error){element('access-error').textContent=error.message;element('access-save').disabled=true;}
}
function renderProxyAuth(s){
  const user=element('proxy-auth-username');if(document.activeElement!==user)user.value=s.proxy_username||'';
  element('proxy-auth-state').textContent=s.proxy_password_configured?'已配置代理密码；留空保留原密码。':'尚未配置代理认证。';
}
async function saveProxyAuth(event){
  event.preventDefault();const error=element('proxy-auth-error'),button=element('proxy-auth-save');error.textContent='';
  const username=element('proxy-auth-username').value.trim(),password=element('proxy-auth-password').value;
  if(!username){error.textContent='请输入代理用户名';return;}
  if(password&&password.length<16){error.textContent='代理密码至少 16 位';return;}
  if(!password&&!mihomoSettings?.proxy_password_configured){error.textContent='请设置代理密码';return;}
  const patch={proxy_username:username};if(password)patch.proxy_password=password;
  button.disabled=true;element('proxy-auth-password').value='';
  try{const d=await mihomoControl('/api/mihomo/settings/patch',patch);for(const key of ['proxy_username','proxy_password_configured']){mihomoSettings[key]=d.settings[key];if(mhSavedSettings)mhSavedSettings[key]=d.settings[key];}renderProxyAuth(d.settings);toast('代理认证已保存');await loadAccessSettings();}catch(e){error.textContent=e.message;}finally{button.disabled=false;}
}
async function prepareAccessCaptcha(){
  if(accessCaptcha)return accessCaptcha;
  return new Promise((resolve,reject)=>{
    const timeout=setTimeout(()=>reject(new Error('验证码加载超时，请刷新后重试')),20000);
    const ready=()=>{if(typeof window.initGeetest4!=='function'){clearTimeout(timeout);reject(new Error('验证码初始化失败'));return;}window.initGeetest4({captchaId:accessAuth.captcha_id,product:'bind',language:'zho',protocol:'https://'},object=>{object.onReady(()=>{clearTimeout(timeout);accessCaptcha=object;resolve(object);}).onSuccess(()=>{const pending=pendingCaptchaResult;pendingCaptchaResult=null;if(pending)pending.resolve(object.getValidate());}).onClose(()=>{const pending=pendingCaptchaResult;pendingCaptchaResult=null;if(pending)pending.reject(new Error('验证已取消'));}).onError(()=>{const pending=pendingCaptchaResult;pendingCaptchaResult=null;if(pending)pending.reject(new Error('验证码服务异常，请重试'));});});};
    if(typeof window.initGeetest4==='function'){ready();return;}
    const script=document.createElement('script');script.src='https://static.geetest.com/v4/gt4.js';script.referrerPolicy='no-referrer';script.onload=ready;script.onerror=()=>{clearTimeout(timeout);reject(new Error('验证码服务加载失败'));};document.head.appendChild(script);
  });
}
async function managementProof(){
  const r=await apiFetch('/api/auth/config');if(!r.ok)throw new Error('验证配置读取失败');accessAuth=await r.json();
  if(!accessAuth.captcha_enabled)return null;
  const captcha=await prepareAccessCaptcha();
  if(pendingCaptchaResult)throw new Error('请先完成当前验证');
  return new Promise((resolve,reject)=>{pendingCaptchaResult={resolve,reject};captcha.reset();captcha.showCaptcha();});
}
async function requestAccessSave(event){
  event.preventDefault();if(accessBusy||!accessSettings)return;
  const error=element('access-error');error.textContent='';const password=element('access-password').value;
  if(!password){error.textContent='请输入管理密码';return;}
  const payload={ssh_wan_enabled:element('access-ssh-enabled').checked,proxy_wan_enabled:element('access-proxy-enabled').checked,password};
  element('access-password').value='';accessBusy=true;element('access-save').disabled=true;
  try{const captcha=await managementProof();await submitAccess(payload,captcha);}catch(e){accessBusy=false;element('access-save').disabled=false;error.textContent=e.message;}
}
async function submitAccess(payload,captcha){
  try{const r=await apiFetch('/api/access',{method:'POST',allowReauthFailure:true,body:JSON.stringify({...payload,captcha:captcha||null})});const d=await r.json();if(!r.ok||d.ok===false)throw new Error(d.error||'公网设置保存失败');renderAccessSettings(d);toast('公网设置已应用');}catch(e){element('access-error').textContent=e.message;try{const r=await apiFetch('/api/access');if(r.ok)renderAccessSettings(await r.json());}catch(_){}}finally{accessBusy=false;element('access-save').disabled=false;if(accessCaptcha)accessCaptcha.reset();}
}

// Only fixed, named actions are dispatched. Attribute contents are never evaluated as code.
const actions={showMihomoTab,loadMihomoRuntime,toggleMihomoRedirect,saveMihomoSettings,addMihomoGroup,removeMihomoPolicy,refreshMihomoProvider,setMihomoGroup,selectMihomoNode,testMihomoNode,testMihomoGroup,addMihomoProxyProvider,addMihomoRuleProvider,removeMihomoProvider,updateQuanxRules,mihomoAction,openSecuritySettings,closeSecuritySettings,randomSecurityPath,saveSecuritySettings,openPwModal,closePwModal,submitChangePw,toggleTheme,doLogout,toggleSidebar,loadAccessSettings,cancelBlockingEdit,blockingEntryAction,saveBlockingSettings,loadTrafficStats,validateAdRules,importAdRules,loadAdBlockRecords,clearAdBlockRecords,checkProjectUpdates};
function dispatchCommand(target){
  const match=/^([A-Za-z][A-Za-z0-9]*)\((.*)\)$/.exec(target.dataset.command||'');if(!match||!Object.prototype.hasOwnProperty.call(actions,match[1]))return;
  const parts=match[2].trim()?match[2].split(/,\s*/):[];const args=[];
  for(const part of parts){if(part==='this')args.push(target);else if(part==='this.dataset.name')args.push(target.dataset.name);else if(part==='true'||part==='false')args.push(part==='true');else if(/^\d+$/.test(part))args.push(Number(part));else if(/^'[^']*'$/.test(part))args.push(part.slice(1,-1));else return;}
  try{Promise.resolve(actions[match[1]](...args)).catch(error=>toast(error.message||'操作失败'));}catch(error){toast(error.message||'操作失败');}
}
document.addEventListener('click',event=>{const target=event.target.closest('[data-command]');if(target&&!target.disabled)dispatchCommand(target);});
document.addEventListener('input',event=>{if(event.target.dataset.input==='renderMihomoCandidates')renderMihomoCandidates();if(event.target.dataset.input==='renderMihomoNodes')renderMihomoNodes();if(event.target.id==='blocking-search')renderBlockingEntries();if(event.target.id==='mh-binary'){const unset=!event.target.value.trim();element('mh-binary-repository').hidden=!unset;element('mh-binary-help').hidden=!unset;}});
document.addEventListener('change',event=>{if(event.target.id==='blocking-match-type')updateBlockingMatchHelp();if(event.target.id==='mh-blocking-enabled')markBlockingDraft();if(['traffic-period','traffic-month'].includes(event.target.id))loadTrafficStats(true);});
document.addEventListener('keydown',event=>{if(event.key==='Escape'){closePwModal();closeSecuritySettings();toggleSidebar(false);}if(event.key==='Enter'&&event.target.id==='pw-new2')submitChangePw();});
element('access-form').addEventListener('submit',requestAccessSave);
element('proxy-auth-form').addEventListener('submit',saveProxyAuth);
element('blocking-entry-form').addEventListener('submit',submitBlockingEntry);
document.addEventListener('visibilitychange',()=>{if(!document.hidden){refresh();loadMihomoRuntime();}});
window.addEventListener('pagehide',()=>{if(pendingCaptchaResult){pendingCaptchaResult.reject(new Error('页面已离开'));pendingCaptchaResult=null;}for(const id of ['access-password','proxy-auth-password','sec-current_password','sec-captcha_key','sec-private_key_pem','pw-old','pw-new','pw-new2'])element(id).value='';});
(async()=>{
  try{let theme='light';try{theme=localStorage.getItem('meridian_theme')||'light';}catch(_){}applyTheme(theme==='dark'?'dark':'light');const r=await apiFetch('/api/auth/status');const d=await r.json();if(!r.ok||!d.authenticated){showLogin();return;}await sessionToken();element('app-view').hidden=false;showMihomoTab('overview');await Promise.all([refresh(),loadMihomoSettings(),loadProjectVersion()]);renderProxyAuth(mihomoSettings||{});refreshTimer=setInterval(()=>{refresh();loadMihomoRuntime();if(!document.querySelector('[data-mh-pane=traffic]').hidden)loadTrafficStats();},5000);}catch(e){element('app-view').hidden=false;element('mihomo-error').textContent=e.message||'工作台加载失败，请刷新页面';}
})();

