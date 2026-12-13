'use strict';
let mihomoSettings = null;
let quanxUpdating = false;
let refreshTimer = null;
let refreshLoading = false;
let dashboardReady = false;
let dashboardActive = true;
let managementToken = '';
let managementLoading = null;
let accessSettings = null;
let accessAuth = null;
let accessCaptcha = null;
let accessBusy = false;
let pendingCaptchaResult = null;
let passwordBusy = false;
let programMaintenanceChoice = '';
let programMaintenanceBusy = false;
let lastCoreTraffic = null;
let projectVersion = null;
let projectVersionLoading = null;
let projectReleaseLoading = false;
let projectReleaseState = null;
let projectReleaseProxy = null;
let projectReleaseGeneration = 0;
let mihomoSavePromise = null;
let restoringOperations = false;
let operationNotice = '';
let lastMihomoStatusError = '';
const readHealth = new Map();
const pendingOperations = new Map();
const operationWaiters = new Map();
const operationStorageKey = 'meridian.operations.v1';
const operationKinds = {'/api/mihomo/settings/patch':'settings','/api/mihomo/settings':'settings','/api/mihomo/action':'core','/api/mihomo/quanx/update':'quanx','/api/mihomo/provider/update':'provider','/api/mihomo/select':'selection','/api/mihomo/delay':'test','/api/mihomo/ad-rules/toggle':'ads','/api/mihomo/ad-rules/validate':'ads','/api/mihomo/ad-rules/import':'ads','/api/mihomo/ad-block-records/clear':'records','/api/access':'access','/api/rules/providers/refresh':'rules','/api/project/update/download':'project-download','/api/components/install':'components','/api/components/config':'components','/api/components/tun':'components','/api/components/uninstall':'components','/api/program/cache/clear':'maintenance','/api/program/defaults/restore':'maintenance'};
const element = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtSpeed = value => { if (!Number.isFinite(value)) return '—'; const n=Math.max(0,value);return n<1024?Math.round(n)+' B/s':n<1048576?(n/1024).toFixed(1)+' KB/s':(n/1048576).toFixed(2)+' MB/s'; };
const fmtTime = value => {const n=Math.max(0,Number(value)||0),d=Math.floor(n/86400),h=Math.floor(n%86400/3600),m=Math.floor(n%3600/60);return (d?d+' 天 ':'')+(h?h+' 小时 ':'')+m+' 分钟';};
function toast(text){const t=element('toast');t.textContent=text;t.style.display='block';clearTimeout(t._tm);t._tm=setTimeout(()=>t.style.display='none',3500);}
function showLogin(){if(!window.securityNavigationPending)location.replace('/__ENTRY_PATH__/');}
function readKey(url){return String(url).split('?')[0];}
function readRetryReady(url){return Date.now()>=(readHealth.get(readKey(url))?.nextAttempt||0);}
function readSucceeded(url){readHealth.set(readKey(url),{failures:0,nextAttempt:0,lastSuccess:Date.now()});}
function readFailed(url){const key=readKey(url),old=readHealth.get(key)||{},failures=Math.min((old.failures||0)+1,4);readHealth.set(key,{...old,failures,nextAttempt:Date.now()+Math.min(30000,5000*2**(failures-1))});}
function staleReadMessage(url){const last=readHealth.get(readKey(url))?.lastSuccess;return last?'当前显示 '+new Date(last).toLocaleTimeString()+' 的数据。连接恢复后自动更新。':'尚未取得状态。连接恢复后自动重试。';}
async function readApiResponse(url,options={},timeoutMs=12000){
  const controller=new AbortController(),source=options.signal;
  let timedOut=false;const abort=()=>controller.abort();
  if(source){if(source.aborted)abort();else source.addEventListener('abort',abort,{once:true});}
  const timer=setTimeout(()=>{timedOut=true;controller.abort();},timeoutMs);
  try{
    const response=await fetch(url,{...options,signal:controller.signal});
    const body=await response.text();
    const buffered=new Response(body||null,{status:response.status,statusText:response.statusText,headers:response.headers});
    if(response.status>=500||response.status===429)readFailed(url);else if(response.ok)readSucceeded(url);
    return buffered;
  }catch(error){readFailed(url);throw new Error(timedOut?'请求超时，请稍后重试':source?.aborted?'请求已取消':'连接中断，请稍后重试');}
  finally{clearTimeout(timer);if(source)source.removeEventListener('abort',abort);}
}
function persistOperations(){try{sessionStorage.setItem(operationStorageKey,JSON.stringify([...pendingOperations.values()]));}catch(_){}}
function clearPendingOperations(){pendingOperations.clear();try{sessionStorage.removeItem(operationStorageKey);}catch(_){}renderOperationState();}
function restoreOperationRecords(){
  try{const records=JSON.parse(sessionStorage.getItem(operationStorageKey)||'[]');if(Array.isArray(records))for(const record of records.slice(0,4)){if(record&&/^[a-f0-9]{32}$/.test(record.id)&&Object.values(operationKinds).includes(record.kind)&&Number.isFinite(record.createdAt)&&Date.now()-record.createdAt<3600000&&record.createdAt<=Date.now())pendingOperations.set(record.id,{id:record.id,kind:record.kind,createdAt:record.createdAt});}}catch(_){}
  persistOperations();renderOperationState();
}
function renderOperationState(){
  const box=element('operation-state'),text=element('operation-status'),button=element('operation-resume');if(!box||!text||!button)return;
  box.hidden=!pendingOperations.size&&!operationNotice;
  text.textContent=pendingOperations.size?(operationWaiters.size?'操作正在执行，请稍候。':'操作结果待确认，请查询进度，勿重复提交。'):operationNotice;
  button.hidden=!pendingOperations.size;button.disabled=operationWaiters.size>0||restoringOperations;
  updatePackageControls();
  renderProgramMaintenanceControls();
  if(typeof renderComponentControls==='function')renderComponentControls();
}
function programMaintenanceLocked(){
  return programMaintenanceBusy||pendingOperations.size>0||!!mihomoSavePromise||quanxUpdating||accessBusy||
    (typeof componentBusy!=='undefined'&&(componentBusy||componentUncertain||componentReadFailed))||
    (typeof componentHasActiveDownload==='function'&&componentHasActiveDownload());
}
function renderProgramMaintenanceControls(){
  const locked=programMaintenanceLocked();
  for(const id of ['program-cache-clear','program-defaults-restore','program-maintenance-confirm','program-maintenance-cancel']){const button=element(id);if(button)button.disabled=locked;}
}
function cancelProgramMaintenance(){
  if(programMaintenanceBusy)return;programMaintenanceChoice='';element('program-maintenance-confirmation').hidden=true;
}
function requestProgramMaintenance(kind){
  if(!['cache','defaults'].includes(kind)||programMaintenanceLocked()){toast('请先等待当前操作完成并获取组件状态。');return;}
  programMaintenanceChoice=kind;
  element('program-maintenance-warning').textContent=kind==='cache'
    ?'清除 Meridian 组件下载残留和未使用的旧组件文件，释放程序缓存。保留正在使用的组件、数据库、账号、订阅、规则和统计数据。此操作无法撤销。'
    :'恢复 Meridian 的 DNS、路由与定时设置，清空订阅、规则源和策略组；停止代理、LAN 接管及组件自启。保留登录与公网安全设置、代理账号、LAN 接口、程序和数据路径、已安装组件。自定义广告规则文件保留但停用。此操作无法撤销。';
  element('program-maintenance-confirmation').hidden=false;renderProgramMaintenanceControls();
}
async function confirmProgramMaintenance(){
  const kind=programMaintenanceChoice;if(!['cache','defaults'].includes(kind)||programMaintenanceLocked())return;
  if(!window.confirm(kind==='cache'?'再次确认：仅清除 Meridian 下载残留和未使用的旧组件缓存？':'再次确认恢复默认？这会清空 Meridian 订阅、规则源和策略组，并停止代理与接管。'))return;
  programMaintenanceBusy=true;renderProgramMaintenanceControls();
  const status=element('program-maintenance-status');status.textContent=kind==='cache'?'正在清除程序缓存…':'正在恢复默认设置…';
  try{
    const response=await apiFetch(kind==='cache'?'/api/program/cache/clear':'/api/program/defaults/restore',{method:'POST',body:JSON.stringify({confirmed:true})});
    const data=await response.json();if(!response.ok||data.ok===false)throw new Error(data.error||'程序维护失败');
    if(kind==='defaults')acceptProgramDefaults(data);
    else if(data.settings)acceptSavedMihomoSettings(data,mhSavedSettings||{},new Map());
    if(Array.isArray(data.components)&&typeof acceptComponentState==='function')acceptComponentState(data);
    if(kind==='defaults'){
      if(typeof componentTunDirty!=='undefined')componentTunDirty=false;
      if(typeof loadComponents==='function')await loadComponents(true);
      status.textContent='已恢复默认。代理、LAN 接管和组件自启已停止；保留项见上方说明。';
    }else status.textContent='已清除 '+Number(data.removed_files||0)+' 个缓存文件，释放 '+fmtMaintenanceBytes(data.removed_bytes)+'。';
    programMaintenanceChoice='';element('program-maintenance-confirmation').hidden=true;toast(kind==='cache'?'程序缓存已清除':'已恢复默认');
  }catch(error){status.textContent=error.message+'。如结果待确认，请查询进度，勿重复提交。';}
  finally{programMaintenanceBusy=false;renderProgramMaintenanceControls();}
}
function fmtMaintenanceBytes(value){const bytes=Math.max(0,Number(value)||0);return bytes<1048576?(bytes/1024).toFixed(1)+' KiB':(bytes/1048576).toFixed(1)+' MiB';}
function acceptProgramDefaults(data){
  // A confirmed reset replaces the entire draft, including hidden form tabs.
  if(typeof componentTunDirty!=='undefined')componentTunDirty=false;
  if(data.settings){mhSavedSettings=structuredClone(data.settings);renderMihomoSettings(structuredClone(data.settings));}
  if(data.status)renderMihomoStatus(data.status);
}
function waitManagementOperation(id){
  if(operationWaiters.has(id))return operationWaiters.get(id);
  const work=(async()=>{
    const started=Date.now();
    while(Date.now()-started<300000){
      await new Promise(resolve=>setTimeout(resolve,document.hidden?2500:800));
      if(document.hidden)continue;
      const response=await readApiResponse('/api/mihomo/operations?id='+id,{credentials:'same-origin',cache:'no-store'});
      if(response.status===401){clearPendingOperations();managementToken='';showLogin();throw new Error('登录已过期，请重新登录');}
      if(response.status>=500||response.status===429)throw new Error('暂无法获取操作状态，请查询进度，勿重复提交');
      if(response.status!==202){pendingOperations.delete(id);persistOperations();return response;}
      const progress=await response.json();if(!progress.pending||progress.operation_id!==id)throw new Error('操作状态无效，请获取状态');
    }
    throw new Error('操作仍在执行，请查询进度，勿重复提交');
  })().catch(error=>{operationNotice=error.message;throw error;}).finally(()=>{operationWaiters.delete(id);renderOperationState();});
  operationWaiters.set(id,work);renderOperationState();return work;
}
async function resumeManagementOperations(){
  if(restoringOperations)return;restoringOperations=true;renderOperationState();
  try{
    await Promise.all([...pendingOperations.keys()].map(async id=>{
      try{const kind=pendingOperations.get(id)?.kind,response=await waitManagementOperation(id);let data=await response.json();
        if(!response.ok||!data.ok)throw new Error(data.error||'操作未完成，请获取状态');
        data=await refreshOperationResult(kind,data);
        if(data.defaults_restored===true)acceptProgramDefaults(data);
        else if(data.settings)acceptSavedMihomoSettings(data,mhSavedSettings||{},new Map());else if(data.status)renderMihomoStatus(data.status);
        if(data.runtime)acceptMihomoRuntime(data.runtime);if(data.ad_rules)renderAdRulesState(data.ad_rules);
        if(data.providers&&kind==='rules')renderRuleProviders(data.providers,data.error);
        if(kind==='project-download')acceptDownloadedPackage(data);
        if((kind==='components'||kind==='maintenance')&&Array.isArray(data.components)&&typeof acceptComponentState==='function')acceptComponentState(data);
        operationNotice='操作已完成。';
      }catch(error){operationNotice=error.message;}
    }));
  }finally{restoringOperations=false;renderOperationState();}
}
async function sessionToken(){if(managementToken)return managementToken;if(!managementLoading)managementLoading=(async()=>{const r=await readApiResponse('/api/session',{credentials:'same-origin',cache:'no-store'});if(r.status===401){clearPendingOperations();showLogin();throw new Error('登录已过期');}const d=await r.json();if(!r.ok||typeof d.csrf!=='string'||!/^[a-f0-9]{64}$/i.test(d.csrf))throw new Error('安全验证失败，请重新登录');managementToken=d.csrf;return managementToken;})().finally(()=>managementLoading=null);return managementLoading;}
async function apiFetch(url,options={}){
  const {allowReauthFailure,...provided}=options;
  const opts={credentials:'same-origin',cache:'no-store',...provided};
  const read=(opts.method||'GET').toUpperCase()==='GET';
  if(!read){
    const token=await sessionToken();
    opts.headers={'Content-Type':'application/json',...opts.headers,'X-Management-Token':token};
    if(opts.body==null)opts.body='{}';
  }
  let response;
  try{response=await readApiResponse(url,opts,read?12000:30000);}
  catch(error){if(read)throw error;throw new Error((/请求超时/.test(error.message)?'请求超时':'连接中断')+'，操作结果待确认。请获取状态，勿重复提交');}
  if(response.status===202){
    const progress=await response.clone().json();
    if(progress.pending&&/^[a-f0-9]{32}$/.test(progress.operation_id||'')){
      const kind=operationKinds[String(url).split('?')[0]];
      if(kind){pendingOperations.set(progress.operation_id,{id:progress.operation_id,kind,createdAt:Date.now()});persistOperations();}
      response=await waitManagementOperation(progress.operation_id);
    }
  }
  if(response.status===401&&!allowReauthFailure){clearPendingOperations();managementToken='';showLogin();throw new Error('登录已过期，请重新登录');}
  if(!read&&response.ok&&operationKinds[readKey(url)]){
    const data=await response.clone().json();
    if(data.ok&&data.refresh_required){const current=await refreshOperationResult(operationKinds[readKey(url)],data);response=new Response(JSON.stringify(current),{status:response.status,headers:{'Content-Type':'application/json'}});}
  }
  return response;
}
async function refreshOperationResult(kind,data){
  if(!data.refresh_required)return data;
  const url=(kind==='components'||kind==='maintenance')?'/api/components':kind==='project-download'?'/api/project/update/status':kind==='rules'?'/api/rules/providers':kind==='access'?'/api/access':['provider','selection','test'].includes(kind)?'/api/mihomo/runtime':'/api/mihomo';
  try{const response=await apiFetch(url),current=await response.json();if(!response.ok||current.ok===false)throw new Error();return {...data,...current,refresh_required:true,result_omitted:true};}
  catch(_){throw new Error('操作已完成，最新状态待确认。请获取状态，勿重复提交');}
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
      if(!r.ok||d.ok===false)throw new Error(d.error||'获取版本信息失败');
      renderProjectVersion(d.version);
      element('project-version-error').textContent='';
    }catch(e){element('project-version-error').textContent=e.message||'获取版本信息失败';}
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
  if(projectReleaseLoading||updatePackageBusy||updatePackageLoading||pendingPackageDownload())return;
  projectReleaseLoading=true;
  const generation=++projectReleaseGeneration,proxy=element('project-update-proxy').checked;
  projectReleaseState=null;projectReleaseProxy=null;
  const button=element('project-check-updates'),status=element('project-update-status'),link=element('project-release-link');
  updateProjectReleaseControls();button.textContent='检查中…';
  status.textContent='正在检查更新…';
  element('project-update-checked').textContent='';element('project-download-details').textContent='';link.hidden=true;link.removeAttribute('href');
  try{
    const r=await apiFetch('/api/project/releases/latest?proxy='+proxy);
    const d=await r.json();
    if(generation!==projectReleaseGeneration||proxy!==element('project-update-proxy').checked)return;
    if(!r.ok||d.ok===false)throw new Error(d.error||'更新检查失败，请稍后重试');
    if(d.current_version)renderProjectVersion(d.current_version);
    if(d.latest_version===null||d.no_release){status.textContent='暂无正式版本。';}
    else if(typeof d.latest_version==='string'&&d.latest_version.length<=80){
      status.textContent=d.update_available?'新版本 '+d.latest_version+' 已发布。'+(d.download_available?'':'暂无兼容更新文件。'):'无需更新。最新发布：'+d.latest_version+'。';
      const releaseUrl=projectReleaseUrl(d.release_url);
      if(releaseUrl){link.href=releaseUrl;link.hidden=false;}
    }else{throw new Error('发布信息无效');}
    projectReleaseState=d;projectReleaseProxy=proxy;
    element('project-download-details').textContent=d.update_available&&d.download_available&&typeof d.asset_name==='string'?d.asset_name+' · '+displaySize(d.download_size):'';
    const checked=Number(d.checked_at);
    if(Number.isFinite(checked)&&checked>0)element('project-update-checked').textContent='上次检查：'+new Date(checked*1000).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'});
  }catch(e){if(generation===projectReleaseGeneration){projectReleaseState=null;status.textContent=e.message||'更新检查失败，请稍后重试';}}
  finally{projectReleaseLoading=false;button.textContent='检查更新';updateProjectReleaseControls();}
}
function projectProxyChanged(){
  ++projectReleaseGeneration;projectReleaseState=null;projectReleaseProxy=null;
  element('project-update-status').textContent='下载方式已更改，请重新检查。';
  element('project-update-checked').textContent='';element('project-download-details').textContent='';
  element('project-release-link').hidden=true;element('project-release-link').removeAttribute('href');
  updateProjectReleaseControls();
}
function pendingPackageDownload(){return [...pendingOperations.values()].some(operation=>operation.kind==='project-download');}
function packageUpdateScheduled(){return ['scheduled','stopping','backing_up','installing','starting','recovering','restarting','rolling_back'].includes(updatePackageState?.phase);}
function projectDownloadAvailable(){return !!projectReleaseState&&!projectReleaseState.no_release&&projectReleaseState.update_available===true&&projectReleaseState.download_available===true&&typeof projectReleaseState.latest_version==='string'&&projectReleaseProxy===element('project-update-proxy').checked;}
function updateProjectReleaseControls(){
  const busy=updatePackageBusy||updatePackageLoading||pendingPackageDownload()||updatePackageState?.downloading===true;
  element('project-check-updates').disabled=projectReleaseLoading||busy;
  element('project-update-proxy').disabled=busy;
  const download=element('project-download-update');download.hidden=!projectDownloadAvailable();
  download.disabled=!projectDownloadAvailable()||projectReleaseLoading||busy||updatePackageUncertain||packageUpdateScheduled()||updatePackageState?.supported===false;
}
let ruleProvidersLoading=false;
let ruleProvidersState=[];
const ruleProviderJobs=new Set();
let ruleInspectionLoading=false;
let diagnosticsLoading=false;
let updatePackageState=null;
let updatePackageLoading=false;
let updatePackageBusy=false;
let updatePackageUncertain=false;
let updateCandidate=null;
function displayStamp(value){if(value==null||value==='')return '—';const date=new Date(typeof value==='number'?value*1000:value);return Number.isNaN(date.getTime())?'—':date.toLocaleString();}
function displaySize(bytes){const n=Number(bytes);return Number.isFinite(n)&&n>=0?(n/1048576).toFixed(2)+' MiB':'—';}
function formatMemoryCompact(kib){const mib=Number(kib)/1024;if(!Number.isFinite(mib)||mib<0)return '—';if(mib>=1024){const gib=mib/1024;return gib.toFixed(gib>=10?0:1).replace(/\.0$/,'')+' GiB';}return Math.round(mib)+' MiB';}
function formatSampleCoverage(seconds){const total=Math.max(0,Math.floor(Number(seconds)||0));if(total>=86400)return '24 小时';const hours=Math.floor(total/3600),minutes=Math.floor(total%3600/60);if(hours)return hours+' 小时'+(minutes?' '+minutes+' 分钟':'');return minutes?minutes+' 分钟':total+' 秒';}
function renderRuleProviders(providers,error=''){
  ruleProvidersState=Array.isArray(providers)?providers:[];
  const list=element('rule-source-list');if(!list)return;list.replaceChildren();
  for(const provider of ruleProvidersState){
    const item=document.createElement('div');item.className='source-state';
    const detail=document.createElement('div'),name=document.createElement('strong'),state=document.createElement('p'),stamp=document.createElement('p');
    name.textContent=String(provider.name||'未命名规则源');
    state.className='mh-caption';state.textContent=(provider.kind==='ad'?'广告规则':'额外规则')+' · '+(provider.enabled?'已启用':'已关闭')+' · '+(Number.isInteger(provider.rule_count)?provider.rule_count.toLocaleString()+' 条':'数量待确认');
    stamp.className='muted mh-caption';stamp.textContent='最近更新 '+displayStamp(provider.updated_at);detail.append(name,state,stamp);
    if(provider.error){const failure=document.createElement('p');failure.className='error-text mh-caption';failure.textContent=String(provider.error);detail.append(failure);}
    const button=document.createElement('button');button.className='sec sm';button.textContent=ruleProviderJobs.has(provider.name)?'刷新中…':'刷新此源';button.disabled=!provider.refreshable||!provider.enabled||ruleProviderJobs.has(provider.name);button.dataset.name=String(provider.name||'');button.dataset.command='refreshRuleSource(this.dataset.name)';item.append(detail,button);list.append(item);
  }
  if(!ruleProvidersState.length){const empty=document.createElement('p');empty.className='muted mh-caption';empty.textContent='未配置额外规则源或广告规则。';list.append(empty);}
  element('rule-source-status').textContent=error||'显示额外规则源及广告规则，不含 QX 分流。';
}
async function loadRuleProviders(){
  if(ruleProvidersLoading)return;ruleProvidersLoading=true;element('rule-source-refresh').disabled=true;
  try{const r=await apiFetch('/api/rules/providers'),d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'获取规则源状态失败');renderRuleProviders(d.providers,d.error);}
  catch(error){element('rule-source-status').textContent=error.message+'。'+staleReadMessage('/api/rules/providers');}
  finally{ruleProvidersLoading=false;element('rule-source-refresh').disabled=false;}
}
async function refreshRuleSource(name){
  const source=ruleProvidersState.find(provider=>provider.name===name);if(!source?.enabled||!source.refreshable||ruleProviderJobs.has(name))return;
  ruleProviderJobs.add(name);renderRuleProviders(ruleProvidersState);
  try{const r=await apiFetch('/api/rules/providers/refresh',{method:'POST',body:JSON.stringify({name})}),d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'规则源刷新失败');renderRuleProviders(d.providers,d.error);if(d.error)throw new Error(d.error);toast('规则源已刷新');}
  catch(error){element('rule-source-status').textContent=error.message;}
  finally{ruleProviderJobs.delete(name);renderRuleProviders(ruleProvidersState,element('rule-source-status').textContent);}
}
async function inspectDomainRules(){
  if(ruleInspectionLoading)return;const domain=element('rule-inspect-domain').value.trim();
  const status=element('rule-inspect-status'),results=element('rule-inspect-results');
  if(!domain||domain.length>253||/[\s/:?#@]/.test(domain)){status.textContent='请填写域名，不含协议、端口或路径。';return;}
  ruleInspectionLoading=true;element('rule-inspect-submit').disabled=true;status.textContent='正在推演域名配置…';results.replaceChildren();
  try{const r=await apiFetch('/api/rules/inspect',{method:'POST',body:JSON.stringify({domain})}),d=await r.json();if(!r.ok||!d.ok||d.mode!=='configuration')throw new Error(d.error||'域名配置推演失败');
    for(const match of Array.isArray(d.matches)?d.matches:[]){const row=document.createElement('div');row.className='rule-match';const title=document.createElement('strong'),detail=document.createElement('p');title.textContent=String(match.policy||'—');detail.className='muted mh-caption';detail.textContent=[Number.isInteger(match.index)?'规则 '+(match.index+1):'',match.rule,match.source,match.unresolved_before?'此前存在未推演规则':''].filter(Boolean).join(' · ');row.append(title,detail);results.append(row);}
    if(!results.children.length){const empty=document.createElement('p');empty.className='muted mh-caption';empty.textContent='参与推演的规则无匹配项。';results.append(empty);}
    status.textContent=(d.complete?'配置推演已完成。':'配置推演存在未确定项。')+(Number(d.skipped_count)>0?' '+d.skipped_count+' 条规则未参与。':'')+(d.note?' '+d.note:'');
  }catch(error){status.textContent=error.message;}finally{ruleInspectionLoading=false;element('rule-inspect-submit').disabled=false;}
}
function diagnosticRow(label,value){const row=document.createElement('div'),term=document.createElement('dt'),detail=document.createElement('dd');term.textContent=label;detail.textContent=String(value);row.append(term,detail);return row;}
async function loadDiagnostics(){
  if(diagnosticsLoading)return;diagnosticsLoading=true;element('diagnostics-load').disabled=true;element('diagnostics-status').textContent='正在生成诊断报告…';
  try{const r=await apiFetch('/api/diagnostics'),d=await r.json();if(!r.ok||!d.ok||!d.report||typeof d.text!=='string')throw new Error(d.error||'获取诊断报告失败');
    const report=d.report,list=element('diagnostics-summary'),checks=element('diagnostics-checks');list.replaceChildren();checks.replaceChildren();
    const process=value=>value?displaySize(Number(value.rss_kb)*1024)+' · CPU '+(Number(value.cpu_percent)||0).toFixed(1)+'%':'未运行';
    const rows=[['Meridian',String(report.version||'—')+' · '+String(report.architecture||'—')],['运行时间',fmtTime(report.uptime_secs)],['管理服务',process(report.processes?.manager)],['Mihomo',process(report.processes?.core)],['核心版本',report.core?.version||'—'],['LAN 接管接口',report.lan?.interface||'—'],['接口状态',String(report.lan?.state||'—')+' · '+(report.lan?.ipv4_configured?'已配置 IPv4':'未配置 IPv4')],['透明接管',report.capture?.active?'已生效':report.capture?.configured?'已配置，未生效':'已关闭'],['接管范围',report.capture?.scope||'—'],['可用内存',displaySize(Number(report.memory?.available_kb)*1024)],['证书有效期',report.tls?.configured?(Number.isFinite(report.tls.days_remaining)?report.tls.days_remaining+' 天':'已配置'):'未配置']];
    list.replaceChildren(...rows.map(([label,value])=>diagnosticRow(label,value)));
    for(const check of Array.isArray(report.checks)?report.checks:[]){const line=document.createElement('p');line.className='mh-caption'+(check.ok?'':' error-text');line.textContent=(check.ok?'通过 · ':'注意 · ')+String(check.name||'检查')+(check.detail?' · '+check.detail:'');checks.append(line);}
    element('diagnostics-report').value=d.text;element('diagnostics-result').hidden=false;element('diagnostics-copy').disabled=false;element('diagnostics-status').textContent='诊断报告已生成。';
  }catch(error){element('diagnostics-status').textContent=error.message;}finally{diagnosticsLoading=false;element('diagnostics-load').disabled=false;}
}
async function copyDiagnostics(){const input=element('diagnostics-report');if(!input.value)return;try{if(!navigator.clipboard?.writeText)throw new Error();await navigator.clipboard.writeText(input.value);element('diagnostics-status').textContent='诊断报告已复制。';}catch(_){const details=input.closest?.('details');if(details)details.open=true;input.focus();input.select();element('diagnostics-status').textContent='请手动复制已选中的报告。';}}
function renderPackageUpdate(state){
  updatePackageState=state;updateCandidate=state.candidate||null;updatePackageUncertain=false;
  const phaseNames={idle:'等待更新',uploading:'正在上传',uploaded:'上传完成，待校验',validated:'更新文件已校验',scheduled:'更新已安排，服务将重启',stopping:'正在停止管理服务',backing_up:'正在备份上一版本',installing:'正在安装',starting:'正在启动新版本',recovering:'正在恢复上一版本',recovered:'更新检查未通过，已恢复上一版本',committed:'更新已安装',installed:'更新已安装',completed:'操作已完成',rolled_back:'已回退',failed:'更新未完成'};
  element('package-update-status').textContent=(state.supported===false?(state.reason||'当前设备不支持网页更新。'):state.downloading?'正在下载并校验更新文件':state.phase==='idle'&&updateCandidate?.validated?'更新文件已校验':phaseNames[state.phase]||String(state.phase||'等待更新'))+(state.error?' · '+state.error:'');
  const candidate=element('package-update-candidate');candidate.replaceChildren();
  if(updateCandidate)candidate.replaceChildren(...[['文件',updateCandidate.name||'—'],['版本',updateCandidate.version||'—'],['架构',updateCandidate.architecture||'—'],['大小',displaySize(updateCandidate.size)],['SHA-256',updateCandidate.sha256||'—']].map(([name,value])=>diagnosticRow(name,value)));
  updatePackageControls();
}
function updatePackageControls(){
  const ready=updatePackageState?.supported===true&&!updatePackageUncertain,busy=updatePackageBusy||updatePackageLoading||pendingPackageDownload()||updatePackageState?.downloading===true,scheduled=packageUpdateScheduled();
  element('package-update-refresh').disabled=updatePackageBusy||updatePackageLoading;element('package-update-file').disabled=busy||!ready||scheduled;element('package-update-sha256').disabled=busy||!ready||scheduled;
  element('package-update-upload').disabled=busy||!ready||scheduled;element('package-update-install').disabled=busy||!ready||scheduled||!updateCandidate?.id||!(updateCandidate.validated===true||['validated','ready'].includes(updatePackageState?.phase));
  element('package-update-rollback').disabled=busy||!ready||scheduled||!updatePackageState?.can_rollback;
  updateProjectReleaseControls();
}
async function loadPackageUpdate(){
  if(updatePackageLoading||updatePackageBusy)return;updatePackageLoading=true;updatePackageControls();
  try{const r=await apiFetch('/api/project/update/status'),d=await r.json();if(!r.ok||!d.ok)throw new Error(d.error||'获取更新状态失败');renderPackageUpdate(d);}
  catch(error){updatePackageUncertain=true;element('package-update-status').textContent=error.message+'。请获取状态后继续。';}finally{updatePackageLoading=false;updatePackageControls();}
}
function packageFileChanged(){if(updatePackageBusy||pendingPackageDownload()||updatePackageState?.downloading)return;updateCandidate=null;if(updatePackageState)updatePackageState={...updatePackageState,candidate:null,phase:'idle'};element('package-update-candidate').replaceChildren();element('package-update-progress').textContent='';updatePackageControls();}
function encodeUpdateChunk(bytes){let value='';for(let start=0;start<bytes.length;start+=32768)value+=String.fromCharCode(...bytes.subarray(start,start+32768));return btoa(value);}
async function packageWrite(path,payload){const response=await apiFetch('/api/project/update/'+path,{method:'POST',body:JSON.stringify(payload)}),data=await response.json();if(!response.ok||!data.ok)throw new Error(data.error||'更新操作失败');return data;}
function acceptDownloadedPackage(data){
  if(data.candidate?.validated!==true||!/^[a-f0-9]{32}$/.test(data.candidate.id||''))throw new Error('下载校验结果待确认，请获取状态');
  renderPackageUpdate({...updatePackageState,supported:true,downloading:false,phase:'validated',candidate:data.candidate,error:''});
  element('package-update-file').value='';
  element('package-update-progress').textContent='下载完成。';
  element('package-update-status').textContent='更新文件已校验，请核对版本后安装。';
}
async function downloadProjectUpdate(){
  if(!projectDownloadAvailable()||projectReleaseLoading||updatePackageBusy||updatePackageLoading||updatePackageUncertain||pendingPackageDownload()||updatePackageState?.downloading||packageUpdateScheduled()||updatePackageState?.supported===false)return;
  const proxy=element('project-update-proxy').checked,generation=projectReleaseGeneration,status=element('package-update-status');
  if(!updatePackageState){await loadPackageUpdate();if(generation!==projectReleaseGeneration||!projectDownloadAvailable()||updatePackageState?.supported!==true||updatePackageUncertain||updatePackageBusy||pendingPackageDownload()||updatePackageState?.downloading||packageUpdateScheduled())return;}
  updatePackageBusy=true;updateCandidate=null;updatePackageState={...updatePackageState,candidate:null};element('package-update-candidate').replaceChildren();element('package-update-progress').textContent='';updatePackageControls();
  status.textContent=proxy?'正在通过代理下载并校验…':'正在直连下载并校验…';
  try{acceptDownloadedPackage(await packageWrite('download',{proxy}));}
  catch(error){updatePackageUncertain=true;status.textContent=error.message+'。请获取状态或查询进度，勿重复提交。';}
  finally{updatePackageBusy=false;updatePackageControls();}
}
async function uploadPackageUpdate(){
  if(updatePackageBusy||updatePackageLoading||updatePackageUncertain||pendingPackageDownload()||updatePackageState?.downloading||packageUpdateScheduled()||updatePackageState?.supported!==true)return;
  const file=element('package-update-file').files?.[0],expected=element('package-update-sha256').value.trim().toLowerCase(),status=element('package-update-status'),progress=element('package-update-progress');
  if(!file||file.size<=0||file.size>32*1048576){status.textContent='请选择不超过 32 MiB 的 ELF 文件。';return;}
  if(expected&&!/^[a-f0-9]{64}$/.test(expected)){status.textContent='SHA-256 须为 64 位十六进制字符。';return;}
  updatePackageBusy=true;updateCandidate=null;element('package-update-candidate').replaceChildren();updatePackageControls();let wrote=false;
  try{if(!globalThis.crypto?.subtle)throw new Error('无法计算 SHA-256，请使用受信任的 HTTPS 连接');
    status.textContent='正在计算 SHA-256…';progress.textContent='';const buffer=await file.arrayBuffer(),bytes=new Uint8Array(buffer),hash=[...new Uint8Array(await crypto.subtle.digest('SHA-256',buffer))].map(value=>value.toString(16).padStart(2,'0')).join('');
    if(expected&&hash!==expected)throw new Error('SHA-256 不一致，文件未上传');
    wrote=true;const begin=await packageWrite('begin',{name:file.name,size:file.size,sha256:hash});
    if(typeof begin.id!=='string'||!begin.id||begin.offset!==0||!Number.isInteger(begin.chunk_size)||begin.chunk_size<=0||begin.chunk_size>196608)throw new Error('上传会话响应无效，请获取更新状态');
    for(let offset=0;offset<bytes.length;){const chunk=bytes.subarray(offset,Math.min(offset+begin.chunk_size,bytes.length)),next=offset+chunk.length;status.textContent='正在上传更新文件…';const reply=await packageWrite('chunk',{id:begin.id,offset,data_base64:encodeUpdateChunk(chunk)});if(reply.offset!==next)throw new Error('上传进度不一致，请获取更新状态');offset=next;progress.textContent=Math.floor(offset/bytes.length*100)+'% · '+displaySize(offset)+' / '+displaySize(bytes.length);}
    status.textContent='正在校验架构与程序…';const validated=await packageWrite('validate',{id:begin.id});if(!validated.candidate?.id)throw new Error('校验结果无效，请获取更新状态');
    renderPackageUpdate({...updatePackageState,phase:'validated',candidate:validated.candidate,error:''});status.textContent='文件已校验，请核对版本后安装。';
  }catch(error){updatePackageUncertain=wrote;status.textContent=error.message;progress.textContent=wrote?'上传或校验结果待确认，请获取状态。':'文件未上传。';}
  finally{updatePackageBusy=false;updatePackageControls();}
}
async function schedulePackageUpdate(rollback=false){
  if(updatePackageBusy||updatePackageLoading||updatePackageUncertain||pendingPackageDownload()||updatePackageState?.downloading||updatePackageState?.supported!==true)return;
  if(rollback?!updatePackageState.can_rollback:!updateCandidate?.id||!(updateCandidate.validated===true||['validated','ready'].includes(updatePackageState.phase)))return;
  if(!window.confirm(rollback?'确认回退上一版本并重启管理服务？当前会话将断开。':'确认安装已校验更新并重启管理服务？当前会话将断开。'))return;
  updatePackageBusy=true;updatePackageControls();
  try{const data=await packageWrite(rollback?'rollback':'install',rollback?{}:{id:updateCandidate.id});if(data.phase!=='scheduled')throw new Error('安装状态待确认，请获取状态');renderPackageUpdate({...updatePackageState,phase:'scheduled',error:''});element('package-update-status').textContent=(rollback?'回退':'更新')+'已安排。服务重启后重新登录，获取状态确认结果。';}
  catch(error){updatePackageUncertain=true;element('package-update-status').textContent=error.message+'。请获取状态，勿重复提交。';}finally{updatePackageBusy=false;updatePackageControls();}
}
function installPackageUpdate(){return schedulePackageUpdate(false);}
function rollbackPackageUpdate(){return schedulePackageUpdate(true);}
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
  if(status.last_error){error.textContent=status.last_error;error.title=status.last_error;}
  else if(lastMihomoStatusError&&error.textContent===lastMihomoStatusError){error.textContent='';error.title='';}
  lastMihomoStatusError=status.last_error||'';
  updateMihomoOverview(status);
  if(typeof renderComponentControls==='function')renderComponentControls();
  renderMihomoLanInterfaces(status);
  const qxStatus = document.getElementById('mh-quanx-status');
  if (qxStatus && !quanxUpdating) {
    if (status.quanx_enabled === false) {
      qxStatus.textContent = 'QX 分流已关闭，配置及已导入内容保留。';
      qxStatus.style.color = '';
    } else if (status.quanx_last_error) {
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
  document.getElementById('mh-quanx-active').checked = s.quanx_enabled !== false;
  document.getElementById('mh-quanx-hours').value = s.quanx_update_interval_hours || 24;
  document.getElementById('mh-download-proxy').value = s.download_proxy || '';
  document.getElementById('mh-download-proxy').placeholder = s.download_proxy_configured?'已配置，留空保留':'http://127.0.0.1:2335';
  element('mh-clear-download-proxy').checked = s.clear_download_proxy===true;
  element('mh-clear-download-proxy-label').hidden = !s.download_proxy_configured;
  document.getElementById('mh-download-proxy').disabled = s.clear_download_proxy===true;
  document.getElementById('mh-default-policy').innerHTML = policyHtml(s.default_policy || 'PROXY');
  document.getElementById('mh-daily-time').value = s.daily_restart_time || '04:00';
  document.getElementById('mh-geo-hours').value = s.geo_update_interval_hours || 168;
  document.getElementById('mh-mixed-port').value = s.mixed_port || 2335;
  document.getElementById('mh-redir-port').value = s.redir_port || 12346;
  document.getElementById('mh-dns-port').value = s.dns_port || 15354;
  renderMihomoDns(s.dns || {});
  const ipv6GuardEl = document.getElementById('mh-ipv6-dns-guard');
  if (ipv6GuardEl) ipv6GuardEl.checked = !!s.ipv6_dns_leak_guard;
  const closeSwitchEl = document.getElementById('mh-close-on-switch');
  if (closeSwitchEl) closeSwitchEl.checked = !!s.close_connections_on_switch;
  const bypassEl = document.getElementById('mh-lan-bypass');
  if (bypassEl) bypassEl.value = Array.isArray(s.lan_bypass_clients) ? s.lan_bypass_clients.join('\n') : '';
  const adUrlEl = document.getElementById('ad-rules-url');
  if (adUrlEl && typeof s.ad_rules_source_url === 'string' && s.ad_rules_source_url.trim()) adUrlEl.value = s.ad_rules_source_url;
  const adProxyEl = document.getElementById('ad-rules-use-proxy');
  if (adProxyEl && typeof s.ad_rules_use_proxy === 'boolean') adProxyEl.checked = s.ad_rules_use_proxy;
  const adAutoEl = document.getElementById('ad-rules-auto-update');
  if (adAutoEl && typeof s.ad_rules_auto_update === 'boolean') adAutoEl.checked = s.ad_rules_auto_update;
  const adHoursEl = document.getElementById('ad-rules-hours');
  if (adHoursEl && s.ad_rules_update_interval_hours) adHoursEl.value = s.ad_rules_update_interval_hours;
  document.getElementById('mh-enabled').checked = !!s.enabled;
  document.getElementById('mh-quanx-enabled').checked = !!s.quanx_auto_update;
  document.getElementById('mh-daily-enabled').checked = !!s.daily_restart_enabled;
  document.getElementById('mh-geo-enabled').checked = !!s.geo_auto_update;
  document.getElementById('mh-cn-direct').checked = !!s.route_cn_direct;
  document.getElementById('mh-redirect-enabled').checked = !!s.redirect_enabled;
  const hwOffloadEl = document.getElementById('mh-hw-direct-offload');
  if (hwOffloadEl) hwOffloadEl.checked = !!s.hardware_direct_offload;
  updateQuanxControls();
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
    if (!r.ok || !d.ok) throw new Error(d.error || '获取代理设置失败');
    acceptSavedMihomoSettings(d,mhSavedSettings||{},new Map());
    loadMihomoRuntime();
  } catch (e) {
    document.getElementById('mihomo-error').textContent = e.message || '获取代理设置失败';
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
  if(typeof mihomoSettings?.quanx_enabled === 'boolean'||!document.getElementById('mh-quanx-active').checked)s.quanx_enabled=document.getElementById('mh-quanx-active').checked;else delete s.quanx_enabled;
  s.quanx_update_interval_hours = Number(document.getElementById('mh-quanx-hours').value);
  const downloadProxy=document.getElementById('mh-download-proxy').value.trim();
  if(downloadProxy)s.download_proxy=downloadProxy;else delete s.download_proxy;
  if(element('mh-clear-download-proxy').checked){s.clear_download_proxy=true;delete s.download_proxy;}else delete s.clear_download_proxy;
  delete s.download_proxy_configured;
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
  const hwOffloadEl = document.getElementById('mh-hw-direct-offload');
  if (hwOffloadEl && (typeof mihomoSettings?.hardware_direct_offload === 'boolean' || hwOffloadEl.checked)) s.hardware_direct_offload = hwOffloadEl.checked;
  const ipv6GuardEl = document.getElementById('mh-ipv6-dns-guard');
  if (ipv6GuardEl && (typeof mihomoSettings?.ipv6_dns_leak_guard === 'boolean' || ipv6GuardEl.checked)) s.ipv6_dns_leak_guard = ipv6GuardEl.checked;
  const closeSwitchEl = document.getElementById('mh-close-on-switch');
  if (closeSwitchEl && (typeof mihomoSettings?.close_connections_on_switch === 'boolean' || closeSwitchEl.checked)) s.close_connections_on_switch = closeSwitchEl.checked;
  const bypassEl = document.getElementById('mh-lan-bypass');
  if (bypassEl) {
    const clients = bypassEl.value.split(/\n/).map(v => v.trim()).filter(Boolean);
    if (Array.isArray(mihomoSettings?.lan_bypass_clients) || clients.length) s.lan_bypass_clients = clients;
  }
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

function mihomoSettingsPatch(current,base){return Object.fromEntries(Object.entries(current).filter(([key,value])=>!['imported_proxy_groups','download_proxy_configured'].includes(key)&&!sameMihomoSettingValue(value,base?.[key])));}
function snapshotMihomoInputs(){
  const values=new Map();
  for(const input of document.querySelectorAll('[data-mh-pane] input[id], [data-mh-pane] textarea[id], [data-mh-pane] select[id]')){
    if(input.closest('#components-panel'))continue;
    if(!['policies','subscriptions','dns','rules','settings','blocking'].includes(input.closest('[data-mh-pane]')?.dataset.mhPane))continue;
    values.set(input.id,{value:input.value,checked:input.checked,active:input===document.activeElement,start:input.selectionStart,end:input.selectionEnd});
  }
  return values;
}
function acceptSavedMihomoSettings(data,baseline,inputBaseline){
  const live=mihomoSettings?readMihomoSettings():{},edits=mihomoSettings?mihomoSettingsPatch(live,baseline):{},inputs=snapshotMihomoInputs();
  mhSavedSettings=structuredClone(data.settings);
  renderMihomoSettings({...data.settings,...edits});
  for(const [id,value]of inputs){const previous=inputBaseline?.get(id);if(!previous||value.value===previous.value&&value.checked===previous.checked)continue;const input=element(id);if(!input)continue;input.value=value.value;if(typeof value.checked==='boolean')input.checked=value.checked;if(value.active){input.focus();if(typeof input.setSelectionRange==='function'&&typeof value.start==='number')try{input.setSelectionRange(value.start,value.end);}catch(_){}}}
  updateQuanxControls();if(data.status)renderMihomoStatus(data.status);
  return Object.keys(mihomoSettingsPatch(readMihomoSettings(),mhSavedSettings)).length;
}
function updateQuanxControls(){
  const enabled=element('mh-quanx-active')?.checked!==false;
  const button=element('mh-quanx-update');if(button)button.disabled=!enabled||quanxUpdating;
  const automatic=element('mh-quanx-enabled');if(automatic)automatic.disabled=!enabled;
}
function saveMihomoSettings(silent=false) {
  if(mihomoSavePromise)return mihomoSavePromise;
  const buttons=[...document.querySelectorAll('[data-command^="saveMihomoSettings("]')].map(button=>({button,disabled:button.disabled,text:button.textContent}));
  for(const {button}of buttons){button.disabled=true;button.setAttribute('aria-busy','true');button.textContent='保存中…';}
  const state=element('settings-save-state');if(state)state.textContent='正在保存配置…';
  mihomoSavePromise=performMihomoSettingsSave(silent).finally(()=>{mihomoSavePromise=null;for(const {button,disabled,text}of buttons){button.disabled=disabled;button.textContent=text;button.removeAttribute('aria-busy');}if(typeof renderComponentControls==='function')renderComponentControls();});
  if(typeof renderComponentControls==='function')renderComponentControls();
  return mihomoSavePromise;
}
async function performMihomoSettingsSave(silent=false) {
  if(typeof componentLoading!=='undefined'&&componentLoading)await componentLoading;
  if(programMaintenanceBusy||typeof componentBusy!=='undefined'&&(componentBusy||componentUncertain||componentReadFailed)){const message='程序维护或组件操作结果待确认，请先获取组件状态。';element('mihomo-error').textContent=message;element('settings-save-state').textContent=message;return false;}
  if([...pendingOperations.values()].some(operation=>['settings','quanx','core','components','maintenance'].includes(operation.kind))){const message='配置操作结果待确认，请查询进度。';element('mihomo-error').textContent=message;element('settings-save-state').textContent=message;return false;}
  const settings = readMihomoSettings();
  if(settings.redirect_enabled&&typeof componentRequireLanRedirect==='function'&&!componentRequireLanRedirect()){const message=componentLanConflictReason();element('mihomo-error').textContent=message;element('settings-save-state').textContent='配置尚未保存。';return false;}
  if (settings.lan_interface !== undefined && !validMihomoLanInterface(settings.lan_interface)) {
    const message = '请填写有效的 LAN 接管接口（1–15 位字母、数字、下划线、连字符或点，且以字母、数字或下划线开头，不能为 lo）';
    document.getElementById('mihomo-error').textContent = message;
    if (!silent) toast(message);
    document.getElementById('mh-lan-interface').focus();
    element('settings-save-state').textContent='配置尚未保存。';
    return false;
  }
  const patch = mihomoSettingsPatch(settings,mhSavedSettings),inputs=snapshotMihomoInputs();
  if (!Object.keys(patch).length) { element('settings-save-state').textContent='配置未变更。';if (!silent) toast('配置未变更'); return true; }
  element('mihomo-error').textContent='';
  try{const r = await apiFetch('/api/mihomo/settings/patch', {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(patch)
  });
  const d = await r.json();
  if (r.ok && d.ok) {
    const draftCount=acceptSavedMihomoSettings(d,settings,inputs);
    element('settings-save-state').textContent=draftCount?'配置已保存，最新修改仍待保存。':'配置已保存。';
    loadMihomoRuntime();
    if (!silent) toast(d.status && d.status.binary_found ? '配置已保存并通过校验' : '配置已保存，请设置 Mihomo 程序路径后校验并启动');
    return true;
  }
  document.getElementById('mihomo-error').textContent = d.error || '保存配置失败';
  element('settings-save-state').textContent='保存失败，当前修改已保留。';
  if (!silent) toast(d.error || '保存配置失败');
  return false;
  }catch(error){element('mihomo-error').textContent=error.message;element('settings-save-state').textContent='保存结果待确认，当前修改已保留。';if(!silent)toast(error.message);return false;}
}

async function updateQuanxRules() {
  if (quanxUpdating||element('mh-quanx-active')?.checked===false) return;
  quanxUpdating = true;
  updateQuanxControls();
  const status = document.getElementById('mh-quanx-status');
  try {
    if (!await saveMihomoSettings(true)) return;
    const baseline=readMihomoSettings(),inputs=snapshotMihomoInputs();
    status.textContent = '正在下载并校验分流规则…';
    status.style.color = '';
    const r = await apiFetch('/api/mihomo/quanx/update', {method:'POST'});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '更新 QX 分流失败');
    quanxUpdating = false;
    acceptSavedMihomoSettings(d,baseline,inputs);
    loadMihomoRuntime();
    toast('Quantumult X 分流规则已更新');
  } catch (e) {
    status.textContent = e.message || '更新 QX 分流失败';
    status.style.color = 'var(--err)';
  } finally {
    quanxUpdating = false;
    updateQuanxControls();
  }
}

async function mihomoAction(action) {
  if(typeof componentState!=='undefined'&&componentState?.managed&&['start','stop'].includes(action)){toast('组件模式下请在基础代理组卡片中控制运行状态。');return;}
  if(['start','restart'].includes(action)&&typeof componentRequireBase==='function'&&!componentRequireBase())return;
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

async function refresh(force=false) {
  if(refreshLoading||document.hidden||window.securityNavigationPending||!force&&!readRetryReady('/api/status'))return;
  refreshLoading=true;
  try {
    const r=await apiFetch('/api/status');
    const s=await r.json();
    if(!r.ok)throw new Error(s.error||'获取状态失败');
    const cpu=typeof s.sys_cpu_realtime_percent==='number'&&Number.isFinite(s.sys_cpu_realtime_percent)?s.sys_cpu_realtime_percent:null;
    const cpuAverage=typeof s.sys_cpu_average_24h==='number'&&Number.isFinite(s.sys_cpu_average_24h)?s.sys_cpu_average_24h:(typeof s.sys_cpu_percent==='number'&&Number.isFinite(s.sys_cpu_percent)?s.sys_cpu_percent:null);
    const memory=Number.isFinite(Number(s.sys_mem_percent))?Number(s.sys_mem_percent):null;
    element('s-cpu').textContent=cpu===null?'—':cpu.toFixed(1)+'%';
    const cpuAverageElement=element('s-cpu-average');if(cpuAverageElement)cpuAverageElement.textContent=cpuAverage===null?'—':cpuAverage.toFixed(1)+'%';
    element('s-mem').textContent=formatMemoryCompact(s.sys_mem_used_kb)+' / '+formatMemoryCompact(s.sys_mem_total_kb);
    element('bar-cpu').style.width=Math.max(0,Math.min(100,cpu??0))+'%';
    element('bar-mem').style.width=Math.max(0,Math.min(100,memory??0))+'%';
    const cpuSub=element('s-cpu-sub');if(cpuSub)cpuSub.textContent=Number(s.sys_cpu_coverage_secs)>0?'有效采样 '+formatSampleCoverage(s.sys_cpu_coverage_secs)+' / 24 小时':'开始采样后显示平均值';
    element('s-mem-sub').textContent=memory===null?'内存使用情况不可用':memory.toFixed(1)+'% 已用';
    const temperature=typeof s.sys_temperature_celsius==='number'&&Number.isFinite(s.sys_temperature_celsius)?s.sys_temperature_celsius:null;
    const temperatureLabel=typeof s.sys_temperature_label==='string'&&s.sys_temperature_label.trim()?s.sys_temperature_label.trim():'温度';
    const temperatureSourceKey=typeof s.sys_temperature_source==='string'?s.sys_temperature_source.trim():'';
    const temperatureSource=({thermal:'thermal',hwmon:'hwmon',proc_tempsensor:'厂商温度接口'})[temperatureSourceKey]||'';
    const temperatureCard=element('s-temperature-card');if(temperatureCard){temperatureCard.hidden=false;element('s-temperature-label').textContent=temperatureLabel;element('s-temperature').textContent=temperature===null?'未检测到':Math.round(temperature)+' °C';element('s-temperature-source').textContent=temperatureSource?'来源：'+temperatureSource:'';}
    element('s-rss').textContent=s.rss_kb?(s.rss_kb/1024).toFixed(1)+' MiB':'—';
    element('s-up-time').textContent=fmtTime(s.uptime_secs);
    element('default-pw-warn').hidden=!s.is_default_password;
    if(typeof s.sr7410_enabled==='boolean')applyPlatformMode(s.sr7410_enabled);
    const ipv6Hint=document.getElementById('ipv6-lan-hint');
    if(ipv6Hint){
      if(s.ipv6_lan_detected)ipv6Hint.textContent=mihomoSettings?.ipv6_dns_leak_guard?'检测到局域网公网 IPv6，IPv6 DNS 防护已启用。':'检测到局域网公网 IPv6，建议启用 IPv6 DNS 防护以防止双栈绕过。';
      else ipv6Hint.textContent='局域网未检测到公网 IPv6。';
    }
    if(s.mihomo)renderMihomoStatus(s.mihomo);
    if(s.traffic)renderCoreTraffic(s);
    element('refresh-status').textContent='最近同步 '+new Date().toLocaleTimeString();
  }catch(error){element('refresh-status').textContent=(error.message||'连接中断')+'。'+staleReadMessage('/api/status');}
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

async function doLogout(){try{await apiFetch('/api/auth/logout',{method:'POST'});}finally{clearPendingOperations();managementToken='';showLogin();}}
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
  const publicState=s.https_public_enabled ?? securitySettings?.public_enabled;
  element('access-https-status').textContent=publicState===undefined?'请在安全设置中配置 HTTPS 面板。':(publicState?'公网已开启':'公网已关闭')+' · HTTPS '+(s.https_port||securitySettings?.https_port||location.port||443);
  if(s.sr7410_disabled){
    const form=document.getElementById('access-form');if(form)form.hidden=true;
    return;
  }
  const ssh=typeof s.ssh_wan_effective==='boolean'?s.ssh_wan_effective:!!s.ssh_wan_enabled;
  const proxy=typeof s.proxy_wan_effective==='boolean'?s.proxy_wan_effective:!!s.proxy_wan_enabled;
  const unavailable=s.available===false||!!s.last_error;
  element('access-ssh-enabled').checked=ssh;
  element('access-proxy-enabled').checked=proxy;
  element('access-ssh-enabled').disabled=unavailable;element('access-proxy-enabled').disabled=unavailable;
  element('access-save').disabled=unavailable;
  element('access-ssh-status').textContent='端口 '+(s.ssh_port||22)+' · '+(unavailable?'状态不可用':ssh?'公网已开启':'公网已关闭');
  element('access-proxy-status').textContent='端口 '+(s.proxy_port||mihomoSettings?.mixed_port||2335)+' · '+(unavailable?'状态不可用':proxy?'公网已开启':'公网已关闭');
  element('access-status').textContent=s.warning||s.message||(!(s.proxy_auth_ready??s.proxy_password_configured)?'启用公网代理前须确认代理认证生效。':'公网代理认证已就绪。');
  if(s.last_error)element('access-error').textContent=s.last_error;
}
async function loadAccessSettings(){
  element('access-error').textContent='';
  try{
    const [response,authResponse,securityResponse]=await Promise.all([apiFetch('/api/access'),apiFetch('/api/auth/config'),apiFetch('/api/security/settings')]);
    const [data,auth,security]=await Promise.all([response.json(),authResponse.json(),securityResponse.json()]);
    if(!response.ok||data.ok===false)throw new Error(data.error||'获取公网状态失败');
    accessAuth=auth;if(securityResponse.ok)securitySettings=security;
    renderAccessSettings(data);renderProxyAuth(mihomoSettings||{});
  }catch(error){element('access-error').textContent=error.message;element('access-save').disabled=true;}
}
function renderProxyAuth(s){
  const user=element('proxy-auth-username');if(document.activeElement!==user)user.value=s.proxy_username||'';
  element('proxy-auth-state').textContent=s.proxy_password_configured?'代理密码已配置，留空保留。':'尚未配置代理认证。';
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
  const r=await apiFetch('/api/auth/config');if(!r.ok)throw new Error('获取验证配置失败');accessAuth=await r.json();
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
function applyPlatformMode(enabled) {
  window.sr7410Enabled = !!enabled;
  const navTerminal = document.getElementById('nav-terminal');
  if (navTerminal) navTerminal.hidden = !window.sr7410Enabled;
  const accessForm = document.getElementById('access-form');
  if (accessForm) accessForm.hidden = !window.sr7410Enabled;
  const secWebSsh = document.getElementById('sec-webssh-guard-row');
  if (secWebSsh) secWebSsh.hidden = !window.sr7410Enabled;
  const srSwitch = document.getElementById('sr7410-mode-enabled');
  if (srSwitch && document.activeElement !== srSwitch) srSwitch.checked = window.sr7410Enabled;
  if (!window.sr7410Enabled && typeof mhCurrentTab === 'string' && mhCurrentTab === 'terminal') {
    showMihomoTab('settings');
  }
}

async function toggleSr7410Mode() {
  const sw = document.getElementById('sr7410-mode-enabled');
  if (!sw) return;
  const enabled = !!sw.checked;
  sw.disabled = true;
  try {
    const r = await apiFetch('/api/platform', {method:'POST', body:JSON.stringify({sr7410_enabled: enabled})});
    const d = await r.json();
    if (!r.ok || d.ok === false) throw new Error(d.error || '切换失败');
    applyPlatformMode(d.sr7410_enabled);
    toast(d.sr7410_enabled ? '已启用 ZTE SR7410 平台扩展' : '已关闭 ZTE SR7410 平台扩展');
    refresh(true);
  } catch (e) {
    sw.checked = !enabled;
    toast(e.message || '切换失败');
  } finally { sw.disabled = false; }
}

async function loadLanClients() {
  const box = document.getElementById('lan-clients-list');
  if (box) box.textContent = '正在扫描局域网设备…';
  try {
    const r = await apiFetch('/api/lan/clients');
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '扫描失败');
    const list = Array.isArray(d.clients) ? d.clients : [];
    if (!list.length) { if (box) box.textContent = '未发现活跃设备。'; return; }
    if (box) {
      box.innerHTML = list.map(c =>
        '<button type="button" class="sec sm" style="margin:2px 4px 2px 0" data-name="' + esc(c.ip) + '" data-command="appendLanBypass(this.dataset.name)">+ ' + esc(c.ip) + ' (' + esc(c.mac) + ')</button>'
      ).join('');
    }
  } catch (e) { if (box) box.textContent = e.message || '扫描失败'; }
}

function appendLanBypass(value) {
  const area = document.getElementById('mh-lan-bypass');
  if (!area || !value) return;
  const current = area.value.split(/\n/).map(v => v.trim()).filter(Boolean);
  if (!current.includes(value)) { current.push(value); area.value = current.join('\n'); }
  toast('已添加 ' + value + '，保存后生效');
}

async function exportConfigBackup() {
  try {
    const r = await apiFetch('/api/backup/export');
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '导出失败');
    const blob = new Blob([JSON.stringify(d.backup, null, 2)], {type:'application/json'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'meridian-backup-' + new Date().toISOString().slice(0,10) + '.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast('配置备份已导出');
  } catch (e) { toast(e.message || '导出失败'); }
}

function triggerConfigRestore() {
  const input = document.getElementById('backup-restore-file');
  if (input) { input.value = ''; input.click(); }
}

async function handleConfigRestoreFile(file) {
  if (!file) return;
  if (file.size > 512 * 1024) { toast('备份文件超过 512 KiB 限制'); return; }
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const r = await apiFetch('/api/backup/restore', {method:'POST', body:JSON.stringify(parsed)});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '恢复失败');
    if (d.settings) acceptSavedMihomoSettings(d, mhSavedSettings || {}, new Map());
    if (typeof d.sr7410_enabled === 'boolean') applyPlatformMode(d.sr7410_enabled);
    toast('配置已恢复并生效');
  } catch (e) { toast(e.message || '恢复失败'); }
}

async function runConnectivityProbe() {
  const btn = document.getElementById('probe-run');
  const status = document.getElementById('probe-status');
  const list = document.getElementById('probe-result');
  if (btn) btn.disabled = true;
  if (status) status.textContent = '正在检测连通性…';
  try {
    const r = await apiFetch('/api/diagnostics/probe', {method:'POST', body:'{}'});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '检测失败');
    if (list) {
      list.hidden = false;
      list.innerHTML = [
        ['国内直连', (d.direct_cn?.ok ? '正常 · ' : '异常 · ') + (d.direct_cn?.detail || '—')],
        ['代理链路', (d.proxy_global?.ok ? '正常 · ' : '异常 · ') + (d.proxy_global?.detail || '—')],
        ['本地 DNS', (d.dns_local?.ok ? '正常 · ' : '异常 · ') + (d.dns_local?.detail || '—')],
        ['IPv6 状态', d.ipv6_lan_detected ? (d.ipv6_dns_leak_guard ? '公网 IPv6（已防护）' : '公网 IPv6（未防护）') : '无公网 IPv6']
      ].map(([k, v]) => '<div><dt>' + esc(k) + '</dt><dd>' + esc(v) + '</dd></div>').join('');
    }
    if (status) status.textContent = '检测完成 · ' + new Date().toLocaleTimeString();
  } catch (e) { if (status) status.textContent = e.message || '检测失败'; }
  finally { if (btn) btn.disabled = false; }
}

async function loadServiceLogs() {
  const btn = document.getElementById('service-logs-load');
  const status = document.getElementById('service-logs-status');
  const out = document.getElementById('service-logs-output');
  if (btn) btn.disabled = true;
  if (status) status.textContent = '正在加载日志…';
  try {
    const r = await apiFetch('/api/diagnostics/logs?lines=200');
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || '加载失败');
    const lines = Array.isArray(d.lines) ? d.lines : [];
    if (out) out.value = lines.length ? lines.join('\n') : '暂无日志。';
    if (status) status.textContent = (d.file ? d.file + ' · ' : '') + lines.length + ' 行（已脱敏）';
  } catch (e) { if (status) status.textContent = e.message || '加载失败'; }
  finally { if (btn) btn.disabled = false; }
}

const actions={showMihomoTab,loadMihomoRuntime,loadMihomoConnections,closeMihomoConnection,closeAllMihomoConnections,toggleMihomoRedirect,saveMihomoSettings,addMihomoGroup,removeMihomoPolicy,refreshMihomoProvider,setMihomoGroup,selectMihomoNode,testMihomoNode,testMihomoGroup,testMihomoGroupAll,saveAdRulesSchedule,addMihomoProxyProvider,addMihomoRuleProvider,removeMihomoProvider,updateQuanxRules,mihomoAction,openSecuritySettings,closeSecuritySettings,randomSecurityPath,saveSecuritySettings,openPwModal,closePwModal,submitChangePw,toggleTheme,doLogout,toggleSidebar,loadAccessSettings,cancelBlockingEdit,blockingEntryAction,saveBlockingSettings,loadTrafficStats,validateAdRules,importAdRules,loadAdBlockRecords,clearAdBlockRecords,checkProjectUpdates,downloadProjectUpdate,resumeManagementOperations,loadRuleProviders,refreshRuleSource,inspectDomainRules,loadDiagnostics,copyDiagnostics,loadPackageUpdate,uploadPackageUpdate,installPackageUpdate,rollbackPackageUpdate,requestProgramMaintenance,cancelProgramMaintenance,confirmProgramMaintenance,loadLanClients,appendLanBypass,exportConfigBackup,triggerConfigRestore,runConnectivityProbe,loadServiceLogs};
if(typeof componentActions==='object')Object.assign(actions,componentActions);
function dispatchCommand(target){
  const match=/^([A-Za-z][A-Za-z0-9]*)\((.*)\)$/.exec(target.dataset.command||'');if(!match||!Object.prototype.hasOwnProperty.call(actions,match[1]))return;
  const parts=match[2].trim()?match[2].split(/,\s*/):[];const args=[];
  for(const part of parts){if(part==='this')args.push(target);else if(part==='this.dataset.name')args.push(target.dataset.name);else if(part==='true'||part==='false')args.push(part==='true');else if(/^\d+$/.test(part))args.push(Number(part));else if(/^'[^']*'$/.test(part))args.push(part.slice(1,-1));else return;}
  try{Promise.resolve(actions[match[1]](...args)).catch(error=>toast(error.message||'操作失败'));}catch(error){toast(error.message||'操作失败');}
}
document.addEventListener('click',event=>{const target=event.target.closest('[data-command]');if(target&&!target.disabled)dispatchCommand(target);});
document.addEventListener('input',event=>{if(event.target.dataset.input==='renderMihomoCandidates')renderMihomoCandidates();if(event.target.dataset.input==='renderMihomoNodes')renderMihomoNodes();if(event.target.id==='blocking-search')renderBlockingEntries();if(event.target.id==='mh-binary'){const unset=!event.target.value.trim();element('mh-binary-repository').hidden=!unset;element('mh-binary-help').hidden=!unset;}});
document.addEventListener('change',event=>{if(event.target.id==='blocking-match-type')updateBlockingMatchHelp();if(event.target.id==='mh-blocking-enabled')markBlockingDraft();if(event.target.id==='mh-quanx-active')updateQuanxControls();if(event.target.id==='mh-clear-download-proxy')element('mh-download-proxy').disabled=event.target.checked;if(event.target.id==='package-update-file')packageFileChanged();if(event.target.id==='project-update-proxy')projectProxyChanged();if(['traffic-period','traffic-month'].includes(event.target.id))loadTrafficStats(true);if(event.target.id==='sr7410-mode-enabled')toggleSr7410Mode();if(event.target.id==='backup-restore-file'&&event.target.files?.[0])handleConfigRestoreFile(event.target.files[0]);});
document.addEventListener('keydown',event=>{if(event.key==='Escape'){closePwModal();closeSecuritySettings();toggleSidebar(false);}if(event.key==='Enter'&&event.target.id==='pw-new2')submitChangePw();});
element('access-form').addEventListener('submit',requestAccessSave);
element('proxy-auth-form').addEventListener('submit',saveProxyAuth);
element('blocking-entry-form').addEventListener('submit',submitBlockingEntry);
element('rule-inspect-form').addEventListener('submit',event=>{event.preventDefault();inspectDomainRules();});
let dashboardPollTick=0;
function stopDashboardPolling(){if(refreshTimer!==null){clearInterval(refreshTimer);refreshTimer=null;}}
function startDashboardPolling(){if(!dashboardReady||!dashboardActive||document.hidden||refreshTimer!==null)return;refreshTimer=setInterval(()=>{dashboardPollTick++;const onOverview=typeof mhCurrentTab==='string'?mhCurrentTab==='overview':true;if(onOverview||dashboardPollTick%6===0)refresh();loadMihomoRuntime();if(!document.querySelector('[data-mh-pane=traffic]').hidden)loadTrafficStats();},5000);}
function resumeDashboardPolling(){if(!dashboardReady||!dashboardActive||document.hidden)return;startDashboardPolling();refresh(true);loadMihomoRuntime(true);if(pendingOperations.size&&!operationWaiters.size)resumeManagementOperations();}
document.addEventListener('visibilitychange',()=>{if(document.hidden)stopDashboardPolling();else resumeDashboardPolling();});
window.addEventListener('pageshow',()=>{dashboardActive=true;resumeDashboardPolling();});
window.addEventListener('pagehide',()=>{dashboardActive=false;stopDashboardPolling();if(pendingCaptchaResult){pendingCaptchaResult.reject(new Error('页面已离开'));pendingCaptchaResult=null;}for(const id of ['access-password','proxy-auth-password','sec-current_password','sec-captcha_key','sec-private_key_pem','pw-old','pw-new','pw-new2'])element(id).value='';});
(async()=>{
  try{let theme='light';try{theme=localStorage.getItem('meridian_theme')||'light';}catch(_){}applyTheme(theme==='dark'?'dark':'light');const r=await apiFetch('/api/auth/status');const d=await r.json();if(!r.ok||!d.authenticated){clearPendingOperations();showLogin();return;}await sessionToken();element('app-view').hidden=false;restoreOperationRecords();showMihomoTab('overview');await Promise.all([refresh(),loadMihomoSettings(),loadProjectVersion()]);renderProxyAuth(mihomoSettings||{});if(pendingOperations.size)resumeManagementOperations();dashboardReady=true;startDashboardPolling();}catch(e){element('app-view').hidden=false;element('mihomo-error').textContent=e.message||'工作台加载失败，请刷新页面';}
})();

