'use strict';
// Component drafts are independent from the network settings form.
let componentState = null;
let componentLoading = null;
let componentBusy = false;
let componentUncertain = false;
let componentReadFailed = false;
let componentLastRead = 0;
let componentDirectoriesLoaded = false;
let componentDirectories = [];
let componentCardsInitialized = false;
let componentConfirmation = '';
let componentUninstallConfirmation = '';
let componentTunDirty = false;
let componentTunBaseline = null;
let componentCapabilityKey = '';
let componentInstalling = '';
let componentProgressTimer = null;
let componentProgressReading = false;
let componentProgressGeneration = 0;
let componentProgressReadFailed = false;
let componentProgressFailures = 0;
let componentProgressActive = true;
const componentDirectoryDrafts = new Map();
const componentDefinitions = {
  base:{name:'基础代理组',description:'常用代理协议、DNS 与分流。',restriction:'组件模式下，节点代理、分流与 LAN 接管依赖基础代理组。'},
  quic:{name:'QUIC 组',description:'Hysteria2 与 TUIC 节点代理。',restriction:'未安装或未启用时，Hysteria2 与 TUIC 节点不可用。依赖基础代理组。'},
  tun:{name:'TUN 组',description:'通过虚拟网络接口接管流量。',restriction:'未安装或未启用时，TUN 接管不可用。启用前须关闭 LAN 透明接管，并启动基础代理组。'}
};

function componentBytes(value){
  if(value===null||value===undefined||!Number.isFinite(Number(value))||Number(value)<0)return '—';
  const bytes=Number(value);
  if(bytes<1024)return Math.round(bytes)+' B';
  if(bytes<1048576)return (bytes/1024).toFixed(1)+' KiB';
  if(bytes<1073741824)return (bytes/1048576).toFixed(1)+' MiB';
  return (bytes/1073741824).toFixed(1)+' GiB';
}
function componentById(id){return componentState?.components?.find(item=>item.id===id)||null;}
function componentDownloadActive(download){return !!download&&['downloading','saving','verifying','installing'].includes(download.phase);}
function componentHasActiveDownload(){return componentState?.components?.some(item=>componentDownloadActive(item.download))===true;}
function renderComponentDownload(id){
  const download=componentById(id)?.download,box=element('component-'+id+'-download-status'),bar=element('component-'+id+'-progress'),text=element('component-'+id+'-progress-text');
  if(!box||!bar||!text)return;box.hidden=!download;if(!download)return;
  const received=Math.max(0,Number(download.received_bytes)||0),total=Math.max(0,Number(download.total_bytes)||0),done=download.phase==='completed';
  const percent=done?100:total>0?Math.min(100,received/total*100):0;
  bar.max=100;if(done||download.phase==='downloading'&&total>0)bar.value=percent;else bar.removeAttribute('value');
  const transferred=componentBytes(received)+(total>0?' / '+componentBytes(total):'');
  const speed=componentBytes(Math.max(0,Number(download.bytes_per_second)||0))+'/s';
  const labels={saving:'正在保存组件文件…',verifying:'正在校验组件…',installing:'校验通过，正在安装…',completed:'安装完成',failed:download.error||'下载或安装失败，请重试。'};
  text.textContent=download.phase==='downloading'?(received===0?'正在连接… · ':'')+percent.toFixed(1)+'% · '+transferred+' · '+speed:labels[download.phase]||'正在准备…';
  if(componentProgressReadFailed&&componentDownloadActive(download))text.textContent+=' · 连接中断，等待更新';
  box.classList.toggle('error-text',download.phase==='failed');box.setAttribute('aria-busy',String(componentDownloadActive(download)));
}
function stopComponentProgress(){
  if(componentProgressTimer!==null){clearTimeout(componentProgressTimer);componentProgressTimer=null;}
}
function scheduleComponentProgress(){
  if(!componentProgressActive||document.hidden||!componentHasActiveDownload()){stopComponentProgress();return;}
  if(componentProgressTimer!==null||componentProgressReading)return;
  componentProgressTimer=setTimeout(pollComponentProgress,Math.min(30000,800*2**componentProgressFailures));
}
async function pollComponentProgress(){
  stopComponentProgress();if(!componentProgressActive||document.hidden||!componentHasActiveDownload()||componentProgressReading)return;
  componentProgressReading=true;const generation=componentProgressGeneration;
  try{
    const response=await apiFetch('/api/components'),data=await response.json();
    if(!response.ok||data.ok===false||!Array.isArray(data.components))throw new Error('无法获取下载进度');
    if(generation!==componentProgressGeneration)return;
    componentProgressReadFailed=false;componentProgressFailures=0;
    const finished=componentHasActiveDownload()&&!data.components.some(item=>componentDownloadActive(item.download));
    // The operation response may still be in flight after installation has
    // completed. Accept its terminal snapshot now; the mutation/pending lock
    // remains active until the operation result is confirmed.
    if(finished){acceptComponentState(data);return;}
    for(const item of data.components){const current=componentById(item.id);if(current)current.download=item.download||null;}
  }catch(_){if(generation===componentProgressGeneration){componentProgressReadFailed=true;componentProgressFailures=Math.min(componentProgressFailures+1,6);}}
  finally{componentProgressReading=false;for(const id of Object.keys(componentDefinitions))renderComponentDownload(id);renderComponentControls();scheduleComponentProgress();}
}
function componentRequiredSpace(item){
  const required=Number(item?.required_space_bytes),size=Number(item?.size_bytes);
  return Number.isFinite(required)&&required>0?required:Number.isFinite(size)&&size>0?size+8*1048576:null;
}
function componentReusableCache(check,path){
  return check?.cache_available===true&&check.path===path;
}
function componentPending(){return typeof pendingOperations!=='undefined'&&[...pendingOperations.values()].some(operation=>['components','maintenance','settings','core','quanx','ads'].includes(operation.kind));}
function componentLocked(){return componentBusy||!!componentLoading||componentUncertain||componentReadFailed||componentPending()||componentHasActiveDownload()||(typeof mihomoSavePromise!=='undefined'&&!!mihomoSavePromise)||(typeof programMaintenanceBusy!=='undefined'&&programMaintenanceBusy);}
function componentDirectoryDraft(id){
  if(!componentDirectoryDrafts.has(id))componentDirectoryDrafts.set(id,{path:'',dirty:false,check:null,checking:false,generation:0});
  return componentDirectoryDrafts.get(id);
}
function componentStatusMessage(message,error=false){
  const status=element('components-status');if(!status)return;
  status.textContent=message;status.classList.toggle('error-text',error);
}
function initializeComponentCards(){
  const list=element('component-cards');if(componentCardsInitialized||!list)return;
  list.innerHTML=Object.entries(componentDefinitions).map(([id,item])=>
    '<article class="component-card" id="component-'+id+'" aria-labelledby="component-'+id+'-name">'+
      '<div class="card-hd"><h4 id="component-'+id+'-name">'+item.name+'</h4><span class="badge dim" id="component-'+id+'-state">等待状态</span></div>'+
      '<p class="muted mh-caption">'+item.description+'</p>'+
      '<dl class="component-metadata"><div><dt>下载大小</dt><dd id="component-'+id+'-size">—</dd></div><div><dt>安装所需空间</dt><dd id="component-'+id+'-required-space">—</dd></div><div><dt>已安装</dt><dd id="component-'+id+'-installed-size">—</dd></div><div><dt>版本</dt><dd id="component-'+id+'-version">—</dd></div><div><dt>进程</dt><dd id="component-'+id+'-pid">—</dd></div></dl>'+
      '<div class="component-switches"><div><span id="component-'+id+'-enabled-label">运行组件</span><label class="switch"><input id="component-'+id+'-enabled" data-component-toggle="'+id+'" data-component-field="enabled" type="checkbox" aria-labelledby="component-'+id+'-name component-'+id+'-enabled-label" disabled><span></span></label></div>'+
      '<div><span id="component-'+id+'-autostart-label">开机自启</span><label class="switch"><input id="component-'+id+'-autostart" data-component-toggle="'+id+'" data-component-field="auto_start" type="checkbox" aria-labelledby="component-'+id+'-name component-'+id+'-autostart-label" disabled><span></span></label></div></div>'+
      '<p class="component-restriction muted mh-caption" id="component-'+id+'-restriction">'+item.restriction+'</p>'+
      '<div id="component-'+id+'-confirmation" class="component-confirmation" hidden><p class="mh-caption">将启用组件管理并切换基础核心，当前网络连接可能中断。</p><div class="btn-row"><button type="button" class="sm" data-command="confirmComponentEnable()">确认启用</button><button type="button" class="sec sm" data-command="cancelComponentEnable()">取消</button></div></div>'+
      '<div id="component-'+id+'-uninstall-confirmation" class="component-confirmation" hidden><p class="error-text mh-caption">卸载将删除'+item.name+'的程序文件并关闭其开机自启。相关功能将不可用，需重新安装后才能使用。组件配置保留；请先停止组件。</p><div class="btn-row"><button type="button" class="danger sm" data-command="confirmComponentUninstall()">继续卸载</button><button type="button" class="sec sm" data-command="cancelComponentUninstall()">取消</button></div></div>'+
      '<details class="component-download"><summary>下载与存储</summary><div class="mh-field"><label for="component-'+id+'-preset">存储位置</label><select id="component-'+id+'-preset" data-component-preset="'+id+'"><option value="">选择目录</option></select></div>'+
      '<div class="mh-field"><label for="component-'+id+'-directory">下载目录</label><input id="component-'+id+'-directory" data-component-directory="'+id+'" type="text" autocomplete="off" spellcheck="false" placeholder="填写设备上的持久目录" aria-describedby="component-'+id+'-space"><p id="component-'+id+'-space" class="muted mh-caption" role="status">请选择目录并检查。</p></div>'+
      '<div class="btn-row"><button type="button" id="component-'+id+'-check" class="sec sm" data-command="checkComponentDirectory(&#39;'+id+'&#39;)" disabled>检查目录</button><button type="button" id="component-'+id+'-install" class="sm" data-command="installComponent(&#39;'+id+'&#39;)" disabled>下载并安装</button><button type="button" id="component-'+id+'-uninstall" class="danger sm" data-command="beginComponentUninstall(&#39;'+id+'&#39;)" disabled>卸载组件</button></div>'+
      '</details><div id="component-'+id+'-download-status" class="component-download-status" hidden><progress id="component-'+id+'-progress" max="100" value="0" aria-label="'+item.name+'下载进度"></progress><p id="component-'+id+'-progress-text" class="mh-caption" role="status" aria-live="polite"></p></div><p id="component-'+id+'-error" class="error-text mh-caption" role="alert"></p>'+
    '</article>'
  ).join('');
  componentCardsInitialized=true;
}
function renderComponentDirectories(){
  for(const id of Object.keys(componentDefinitions)){
    const select=element('component-'+id+'-preset');if(!select)continue;
    const selected=select.value;
    const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='选择目录';
    const options=componentDirectories.map(directory=>{
      const option=document.createElement('option');option.value=directory.path;
      option.disabled=directory.writable!==true||directory.persistent!==true;
      option.textContent=directory.path+' · '+(option.disabled?(directory.reason||'不可用'):'可用 '+componentBytes(directory.free_bytes)+' / 共 '+componentBytes(directory.total_bytes));
      return option;
    });
    select.replaceChildren(placeholder,...options);select.value=selected;
  }
}
function componentSpaceText(check){
  if(!check)return '请选择目录并检查。';
  if(check.writable!==true||check.persistent!==true)return check.reason||'该目录不可用，请选择可写的持久目录。';
  return '可用 '+componentBytes(check.free_bytes)+' / 共 '+componentBytes(check.total_bytes);
}
function componentCanInstall(id){
  const item=componentById(id),draft=componentDirectoryDraft(id),check=draft.check;
  const reusable=componentReusableCache(check,draft.path);
  return !componentLocked()&&!draft.checking&&(!!item?.download_available||reusable)&&!!draft.path&&!!check&&check.writable===true&&check.persistent===true&&check.path===draft.path&&
    Number.isFinite(Number(item?.size_bytes))&&Number(item.size_bytes)>0&&(reusable||
      (Number.isFinite(Number(check.free_bytes))&&Number(check.free_bytes)>=componentRequiredSpace(item)));
}
function componentInstallationRecorded(item){return typeof item?.installation_recorded==='boolean'?item.installation_recorded:item?.installed===true;}
function componentUninstallBlockedReason(id){
  const item=componentById(id);
  if(!componentDefinitions[id]||!componentInstallationRecorded(item))return '组件尚未安装。';
  if(item.enabled||item.running)return '请先停止该组件，再卸载。';
  if(id==='base'&&componentState.components.some(dependency=>dependency.id!=='base'&&(dependency.enabled||dependency.running||dependency.auto_start)))return '请先关闭 QUIC 组和 TUN 组的运行与开机自启，再卸载基础代理组。';
  return '';
}
function renderComponentControls(){
  if(!componentCardsInitialized)return;
  const base=componentById('base'),locked=componentLocked(),known=!!componentState;
  const dependentEnabled=componentState?.components?.some(item=>item.id!=='base'&&(item.enabled||item.running));
  const dependentAutomatic=componentState?.components?.some(item=>item.id!=='base'&&item.auto_start);
  for(const id of Object.keys(componentDefinitions)){
    const item=componentById(id),draft=componentDirectoryDraft(id),installed=item?.installed===true,recorded=componentInstallationRecorded(item);
    const enable=element('component-'+id+'-enabled'),automatic=element('component-'+id+'-autostart');
    if(enable){
      const dependencyMissing=id!=='base'&&(!base?.installed||!base?.enabled||!base?.running);
      const redirectConflict=id==='tun'&&!item?.enabled&&componentLanRedirectActive();
      enable.checked=item?.enabled===true;
      enable.disabled=!known||locked||(!installed&&!item?.enabled)||(dependencyMissing&&!item?.enabled)||(id==='base'&&item?.enabled&&!!dependentEnabled)||!!redirectConflict;
      enable.title=id==='base'&&item?.enabled&&dependentEnabled?'请先关闭 QUIC 组和 TUN 组':!installed&&!item?.enabled?'请先下载并安装组件':redirectConflict?'请先关闭 LAN 透明接管':dependencyMissing&&!item?.enabled?'请先启动基础代理组':'';
    }
    if(automatic){
      const needsActivation=!componentState?.managed,dependencyMissing=id!=='base'&&!base?.auto_start&&!item?.auto_start,dependentConflict=id==='base'&&item?.auto_start&&dependentAutomatic,redirectConflict=id==='tun'&&!item?.auto_start&&componentLanRedirectActive();
      automatic.checked=item?.auto_start===true;automatic.disabled=!known||locked||(!installed&&!item?.auto_start)||(needsActivation&&!item?.auto_start)||dependencyMissing||!!dependentConflict||!!redirectConflict;
      automatic.title=dependentConflict?'请先关闭 QUIC 组和 TUN 组的开机自启':!installed&&!item?.auto_start?'请先下载并安装组件':needsActivation&&!item?.auto_start?'请先启用基础代理组完成切换':dependencyMissing?'请先开启基础代理组的开机自启':redirectConflict?'请先关闭 LAN 透明接管':'';
    }
    const restriction=element('component-'+id+'-restriction');if(restriction)restriction.textContent=componentDefinitions[id].restriction+(id==='base'&&!componentState?.managed&&installed?' 开机自启须先启用基础代理组完成切换。':'');
    const input=element('component-'+id+'-directory'),select=element('component-'+id+'-preset');
    if(input)input.disabled=locked||draft.checking;if(select)select.disabled=locked||draft.checking;
    const check=element('component-'+id+'-check');if(check){check.disabled=locked||draft.checking||!draft.path.trim();check.textContent=draft.checking?'检查中…':'检查目录';}
    const reusable=componentReusableCache(draft.check,draft.path),required=componentRequiredSpace(item);
    const lowSpace=!!draft.check&&draft.check.writable===true&&draft.check.persistent===true&&!reusable&&required!==null&&Number(draft.check.free_bytes)<required;
    const install=element('component-'+id+'-install');if(install){install.disabled=!componentCanInstall(id);install.textContent=reusable?'从本地缓存安装':installed?'重新下载并安装':'下载并安装';install.title=!item?.download_available&&!reusable?'当前架构的组件暂不可下载':'';}
    const confirmation=element('component-'+id+'-confirmation');if(confirmation)confirmation.hidden=componentConfirmation!==id;
    const uninstall=element('component-'+id+'-uninstall');if(uninstall){const reason=componentUninstallBlockedReason(id);uninstall.disabled=!known||locked||!!reason;uninstall.title=reason;uninstall.hidden=!recorded;}
    const uninstallConfirmation=element('component-'+id+'-uninstall-confirmation');if(uninstallConfirmation)uninstallConfirmation.hidden=componentUninstallConfirmation!==id||!recorded;
    const space=element('component-'+id+'-space');if(space){space.textContent=componentSpaceText(draft.check)+(reusable?' · 已校验本地缓存，无需重新下载':lowSpace?' · 空间不足，下载至少需要 '+componentBytes(required):'');space.classList.toggle('error-text',!!draft.check&&(draft.check.writable!==true||draft.check.persistent!==true||lowSpace));}
  }
  const tun=componentById('tun'),tunAvailable=!!tun?.installed&&!locked;
  for(const id of ['component-tun-interface','component-tun-stack','component-tun-auto-route','component-tun-strict-route','component-tun-save']){const input=element(id);if(input)input.disabled=!tunAvailable;}
  const proxy=element('components-proxy');if(proxy)proxy.disabled=locked;
  const refresh=element('components-refresh');if(refresh)refresh.disabled=componentBusy||!!componentLoading;
  for(const button of document.querySelectorAll('#components-panel .component-confirmation button'))button.disabled=locked;
  applyComponentAvailability();
  if(typeof renderProgramMaintenanceControls==='function')renderProgramMaintenanceControls();
}
function readComponentTun(){return {interface_name:element('component-tun-interface')?.value.trim()||'',stack:element('component-tun-stack')?.value||'system',auto_route:!!element('component-tun-auto-route')?.checked,strict_route:!!element('component-tun-strict-route')?.checked};}
function renderComponentTun(tun){
  if(!tun)return;componentTunBaseline=structuredClone(tun);if(componentTunDirty)return;
  element('component-tun-interface').value=tun.interface_name||'meridian0';
  element('component-tun-stack').value=tun.stack||'system';
  element('component-tun-auto-route').checked=tun.auto_route!==false;
  element('component-tun-strict-route').checked=tun.strict_route!==false;
}
function acceptComponentState(data){
  if(!data||!Array.isArray(data.components))throw new Error('组件状态无效，请重新获取。');
  initializeComponentCards();componentProgressGeneration++;componentState=structuredClone(data);componentReadFailed=false;componentUncertain=false;componentProgressReadFailed=false;componentProgressFailures=0;
  for(const id of Object.keys(componentDefinitions)){
    const item=componentById(id),draft=componentDirectoryDraft(id);if(!item)continue;
    if(!draft.dirty){draft.path=item.directory||draft.path;const input=element('component-'+id+'-directory');if(input)input.value=draft.path;}
    const unhealthy=componentInstallationRecorded(item)&&!item.installed;
    const badge=element('component-'+id+'-state');badge.textContent=item.running?'运行中':unhealthy?'安装异常':!item.installed?'未安装':item.enabled?'启动异常':'已停止';
    badge.className='badge '+(item.running?'ok':unhealthy||item.enabled?'warn':'dim');
    element('component-'+id+'-size').textContent=componentBytes(item.size_bytes);
    element('component-'+id+'-required-space').textContent=componentBytes(componentRequiredSpace(item));
    element('component-'+id+'-installed-size').textContent=item.installed?componentBytes(item.installed_size_bytes):'—';
    element('component-'+id+'-version').textContent=item.version||'—';
    element('component-'+id+'-pid').textContent=item.running&&item.pid?'PID '+item.pid:'—';
    element('component-'+id+'-error').textContent=item.last_error||'';
    renderComponentDownload(id);
  }
  renderComponentTun(data.tun);
  if(data.settings&&typeof acceptSavedMihomoSettings==='function'){
    acceptSavedMihomoSettings(data,mhSavedSettings||{},new Map());
    if(data.managed){
      // These hidden legacy controls belong to the component manager after migration.
      element('mh-binary').value=data.settings.binary_path||'';element('mh-enabled').checked=data.settings.enabled===true;
      if(typeof mihomoSettings!=='undefined'&&mihomoSettings){mihomoSettings.binary_path=data.settings.binary_path||'';mihomoSettings.enabled=data.settings.enabled===true;}
    }
  }
  else if(data.status&&typeof renderMihomoStatus==='function')renderMihomoStatus(data.status);
  renderComponentControls();
  const capabilityKey=JSON.stringify([!!data.managed,...data.components.map(item=>[item.id,!!item.installed,!!item.enabled,!!item.running])]);
  if(componentCapabilityKey!==capabilityKey){componentCapabilityKey=capabilityKey;if(typeof mhRenderKeys!=='undefined'){mhRenderKeys.delete('policies');mhRenderKeys.delete('nodes');}if(typeof renderActiveMihomoRuntime==='function')renderActiveMihomoRuntime();}
  const mode=element('components-mode');if(mode)mode.textContent=data.managed?'组件独立运行，按设置恢复开机启动。':'首次启用基础代理组后进入组件模式。现有核心继续按原配置运行。';
  const legacy=element('legacy-core-controls');if(legacy)legacy.hidden=!!data.managed;
  const legacyStart=element('legacy-core-autostart');if(legacyStart)legacyStart.hidden=!!data.managed;
  scheduleComponentProgress();
  return data;
}
async function loadComponentDirectories(){
  try{const response=await apiFetch('/api/components/directories'),data=await response.json();if(!response.ok||data.ok===false||!Array.isArray(data.directories))throw new Error(data.error||'无法读取存储目录');componentDirectories=data.directories.filter(item=>item&&typeof item.path==='string');componentDirectoriesLoaded=true;renderComponentDirectories();}
  catch(error){componentStatusMessage(error.message||'无法读取存储目录，请填写目录后检查。',true);}
}
function loadComponents(force=false){
  initializeComponentCards();if(componentLoading)return componentLoading;if(componentBusy||(!force&&Date.now()-componentLastRead<3000))return Promise.resolve(componentState);
  componentLoading=(async()=>{
    const response=await apiFetch('/api/components'),data=await response.json();if(!response.ok||data.ok===false)throw new Error(data.error||'无法获取组件状态');
    acceptComponentState(data);componentLastRead=Date.now();componentStatusMessage(componentPending()?'操作正在执行，请稍候。':'组件状态已更新。');
    if(!componentDirectoriesLoaded)await loadComponentDirectories();return data;
  })().catch(error=>{componentReadFailed=true;componentStatusMessage(error.message||'无法获取组件状态',true);return null;}).finally(()=>{componentLoading=null;renderComponentControls();});
  renderComponentControls();return componentLoading;
}
function componentDirectoryChanged(id,value){
  const draft=componentDirectoryDraft(id);draft.path=value;draft.dirty=true;draft.check=null;draft.checking=false;draft.generation++;renderComponentControls();
}
async function checkComponentDirectory(id){
  if(!componentDefinitions[id]||componentLocked())return false;
  const draft=componentDirectoryDraft(id),path=element('component-'+id+'-directory').value.trim();
  if(!path){componentStatusMessage('请填写下载目录。',true);return false;}
  draft.path=path;draft.dirty=true;draft.check=null;draft.checking=true;const generation=++draft.generation;renderComponentControls();
  try{
    const response=await apiFetch('/api/components/directory/check',{method:'POST',body:JSON.stringify({path,id})}),data=await response.json();
    if(generation!==draft.generation||draft.path!==path)return false;
    if(!response.ok||data.ok===false)throw new Error(data.error||data.reason||'目录检查失败');
    const checked=data.directory&&typeof data.directory==='object'?data.directory:data;
    if(typeof checked.path!=='string'||!checked.path)throw new Error('目录检查结果无效');
    draft.path=checked.path;draft.check=checked;element('component-'+id+'-directory').value=checked.path;
    const valid=checked.writable===true&&checked.persistent===true;componentStatusMessage(valid?'目录检查通过。':checked.reason||'该目录不可用于安装。',!valid);return valid;
  }catch(error){if(generation===draft.generation){draft.check={path,writable:false,persistent:false,reason:error.message};componentStatusMessage(error.message,true);}return false;}
  finally{if(generation===draft.generation)draft.checking=false;renderComponentControls();}
}
async function componentMutation(path,payload,message){
  if(componentLocked())return null;componentBusy=true;componentConfirmation='';componentUninstallConfirmation='';componentStatusMessage(message);renderComponentControls();
  try{
    const response=await apiFetch(path,{method:'POST',body:JSON.stringify(payload)}),data=await response.json();if(!response.ok||data.ok===false)throw new Error(data.error||'组件操作未完成');
    if(Array.isArray(data.components))acceptComponentState(data);
    else if(Array.isArray(data.result?.components))acceptComponentState(data.result);
    else {const current=await apiFetch('/api/components'),state=await current.json();if(!current.ok||state.ok===false)throw new Error('操作已完成，最新状态待确认。请获取状态，勿重复提交');acceptComponentState(state);}
    componentStatusMessage('操作已完成。');return data;
  }catch(error){componentUncertain=componentPending()||/待确认|连接中断|仍在执行|暂无法|请求超时/.test(error.message||'');componentStatusMessage(error.message||'组件操作失败',true);return null;}
  finally{componentBusy=false;renderComponentControls();}
}
async function installComponent(id){
  if(!componentDefinitions[id]||componentLocked())return;
  const draft=componentDirectoryDraft(id);if(!draft.check||draft.check.path!==draft.path){if(!await checkComponentDirectory(id))return;}
  if(!componentCanInstall(id)){componentStatusMessage('请确认组件可下载、目录可用且空间充足。',true);return;}
  const path=draft.path,reusable=componentReusableCache(draft.check,path);componentInstalling=id;
  try{
    const payload={id,directory:path,proxy:element('components-proxy')?.checked===true};if(reusable)payload.cache_only=true;
    const work=componentMutation('/api/components/install',payload,reusable?'正在校验并安装本地缓存…':'正在下载、校验并安装组件…');
    const item=componentById(id);if(item)item.download={phase:reusable?'verifying':'downloading',received_bytes:reusable?item.size_bytes:0,total_bytes:item.size_bytes,bytes_per_second:0,error:''};
    renderComponentDownload(id);scheduleComponentProgress();
    const result=await work;
    if(result){if(draft.path===path)draft.dirty=false;draft.check=null;}
    else if(!componentUncertain&&componentDownloadActive(componentById(id)?.download)){componentById(id).download={...componentById(id).download,phase:'failed',bytes_per_second:0,error:element('components-status')?.textContent||'下载或安装失败，请重试。'};}
  }finally{componentInstalling='';componentProgressGeneration++;renderComponentDownload(id);renderComponentControls();scheduleComponentProgress();}
}
function confirmComponentEnable(){const id=componentConfirmation;if(id)return changeComponentSetting(id,'enabled',true,true);}
function cancelComponentEnable(){componentConfirmation='';renderComponentControls();}
function beginComponentUninstall(id){
  if(!componentDefinitions[id]||componentLocked())return;
  const reason=componentUninstallBlockedReason(id);if(reason){componentStatusMessage(reason,true);return;}
  componentConfirmation='';componentUninstallConfirmation=id;renderComponentControls();
}
function cancelComponentUninstall(){componentUninstallConfirmation='';renderComponentControls();}
async function confirmComponentUninstall(){
  const id=componentUninstallConfirmation;if(!id||componentLocked())return;
  const reason=componentUninstallBlockedReason(id);if(reason){cancelComponentUninstall();componentStatusMessage(reason,true);return;}
  if(!window.confirm('再次确认：卸载'+componentDefinitions[id].name+'？程序文件将被删除，相关功能需重新安装后才能恢复。'))return;
  const result=await componentMutation('/api/components/uninstall',{id,confirmed:true},'正在卸载组件…');
  if(result){const draft=componentDirectoryDraft(id);draft.check=null;draft.dirty=false;renderComponentControls();componentStatusMessage(componentDefinitions[id].name+'已卸载，配置已保留。');}
}
async function changeComponentSetting(id,field,value,confirmed=false){
  if(!componentDefinitions[id]||!['enabled','auto_start'].includes(field))return;
  const item=componentById(id),base=componentById('base');if(componentLocked()||!item||(!item.installed&&(value||!item[field]))){renderComponentControls();return;}
  if(field==='auto_start'&&value&&!componentState?.managed){componentStatusMessage('请先启用基础代理组完成切换，再设置开机自启。',true);renderComponentControls();return;}
  if(field==='auto_start'&&value&&id!=='base'&&!base?.auto_start){componentStatusMessage('请先开启基础代理组的开机自启。',true);renderComponentControls();return;}
  if(id==='base'&&!value&&componentState?.components?.some(dependency=>dependency.id!=='base'&&(field==='enabled'?(dependency.enabled||dependency.running):dependency.auto_start))){componentStatusMessage(field==='enabled'?'请先关闭 QUIC 组和 TUN 组。':'请先关闭 QUIC 组和 TUN 组的开机自启。',true);renderComponentControls();return;}
  if(field==='enabled'&&value&&id!=='base'&&(!base?.installed||!base?.enabled||!base?.running)){componentStatusMessage('请先启动基础代理组。',true);renderComponentControls();return;}
  if(value&&id==='tun'&&componentLanRedirectActive()){componentStatusMessage('请先关闭 LAN 透明接管，再启用 TUN 或设置其开机自启。',true);renderComponentControls();return;}
  if(field==='enabled'&&value&&id==='base'&&!componentState?.managed&&!confirmed){componentUninstallConfirmation='';componentConfirmation=id;renderComponentControls();return;}
  await componentMutation('/api/components/config',{id,[field]:!!value},field==='enabled'?(value?'正在启动组件…':'正在停止组件…'):'正在保存开机启动设置…');
}
async function saveComponentTun(){
  if(!componentById('tun')?.installed||componentLocked())return;const settings=readComponentTun();
  if(!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/.test(settings.interface_name)||settings.interface_name==='lo'){componentStatusMessage('请填写有效的 TUN 接口名称。以字母、数字或下划线开头，可含短横线和点，最多 15 个字符。',true);return;}
  const before=JSON.stringify(settings),data=await componentMutation('/api/components/tun',settings,'正在应用 TUN 配置…');
  if(data&&JSON.stringify(readComponentTun())===before){componentTunDirty=false;renderComponentTun(componentTunBaseline);}
}
function componentRequireBase(){
  if(!componentState?.managed)return true;const base=componentById('base');if(base?.installed&&base?.enabled&&base?.running)return true;
  toast(base?.installed?'请先启动基础代理组':'请先下载并安装基础代理组');return false;
}
function componentNodeUnavailableReason(nodeOrName){
  if(!componentState?.managed)return '';
  const base=componentById('base');if(!base?.installed||!base?.enabled||!base?.running)return '需启用基础代理组';
  let node=typeof nodeOrName==='string'?(typeof mhRuntime!=='undefined'?mhRuntime.nodes.find(item=>item.name===nodeOrName):null):nodeOrName;
  if(!node&&typeof nodeOrName==='string'&&typeof mhRuntime!=='undefined'){
    let name=nodeOrName;const seen=new Set();
    for(let depth=0;depth<32&&!seen.has(name);depth++){seen.add(name);node=mhRuntime.nodes.find(item=>item.name===name);if(node)break;const group=mhRuntime.groups.find(item=>item.name===name);if(!group?.selected)break;name=group.selected;}
  }
  const type=String(node?.node_type||'').toLowerCase().replace(/[\s_-]/g,'');
  if(['hysteria','hysteria2','hy2','tuic'].includes(type)){const quic=componentById('quic');if(!quic?.installed||!quic?.enabled||!quic?.running)return '需启用 QUIC 组';}
  return '';
}
function componentNodeAvailable(nodeOrName){return componentNodeUnavailableReason(nodeOrName)==='';}
function componentLanRedirectActive(){return !!(mhLastStatus?.redirect_enabled||element('mh-redirect-enabled')?.checked);}
function componentLanConflictReason(){const tun=componentById('tun');return componentState?.managed&&(tun?.enabled||tun?.running||tun?.auto_start)?'请先关闭 TUN 组运行与开机自启，再启用 LAN 透明接管。':'';}
function componentRequireLanRedirect(){const reason=componentLanConflictReason();if(reason){toast(reason);return false;}return true;}
function applyComponentAvailability(){
  const managed=componentState?.managed===true,base=componentById('base'),available=!managed||!!(base?.installed&&base?.enabled&&base?.running);
  const message=!base?.installed?'基础代理组未安装。节点代理、分流与 LAN 接管不可用。':'基础代理组未运行。配置可以编辑，启动后生效。';
  for(const notice of document.querySelectorAll('[data-component-notice]')){notice.hidden=!managed||available;notice.textContent=message;}
  const conflict=componentLanConflictReason(),redirect=element('mh-transparent-btn'),redirectUnavailable=!mhLastStatus?.redirect_enabled&&(managed&&!available||!!conflict);
  if(redirect){redirect.disabled=(typeof mhBusy!=='undefined'&&mhBusy)||redirectUnavailable;redirect.title=redirectUnavailable?conflict||message:'';}
  const setting=element('mh-redirect-enabled');if(setting){setting.disabled=!!conflict&&!setting.checked;setting.title=conflict;}
  const legacyStart=element('mh-enabled');if(legacyStart&&!managed){legacyStart.disabled=false;legacyStart.title='';}
  if(legacyStart&&managed){legacyStart.disabled=true;legacyStart.title='请在基础代理组卡片中设置开机自启';}
  for(const id of ['mh-core-start','mh-core-stop']){const button=element(id);if(button){button.disabled=managed;button.title=managed?'请在基础代理组卡片中控制运行状态':'';}}
}
const componentActions={loadComponents:()=>loadComponents(true),checkComponentDirectory,installComponent,confirmComponentEnable,cancelComponentEnable,beginComponentUninstall,confirmComponentUninstall,cancelComponentUninstall,saveComponentTun};
document.addEventListener('input',event=>{
  const input=event.target;if(input.dataset.componentDirectory)componentDirectoryChanged(input.dataset.componentDirectory,input.value);
  if(input.closest?.('#component-tun-settings'))componentTunDirty=true;
});
document.addEventListener('change',event=>{
  const input=event.target;
  if(input.dataset.componentPreset){const id=input.dataset.componentPreset;if(input.value){element('component-'+id+'-directory').value=input.value;componentDirectoryChanged(id,input.value);checkComponentDirectory(id);}}
  if(input.dataset.componentToggle)changeComponentSetting(input.dataset.componentToggle,input.dataset.componentField,input.checked);
  if(input.closest?.('#component-tun-settings'))componentTunDirty=true;
});
document.addEventListener('visibilitychange',()=>{if(document.hidden)stopComponentProgress();else scheduleComponentProgress();});
window.addEventListener('pagehide',()=>{componentProgressActive=false;componentProgressGeneration++;stopComponentProgress();});
window.addEventListener('pageshow',()=>{componentProgressActive=true;scheduleComponentProgress();});
