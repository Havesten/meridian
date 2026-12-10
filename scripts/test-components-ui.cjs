'use strict';
// Offline behavior tests: node scripts/test-components-ui.cjs
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
class Element{
  constructor(id=''){this.id=id;this.value='';this.checked=false;this.disabled=false;this.hidden=false;this.textContent='';this.innerHTML='';this.dataset={};this.children=[];this.title='';this.attributes=new Map();const classes=new Set();this.classList={toggle:(name,on)=>on?classes.add(name):classes.delete(name),contains:name=>classes.has(name)};}
  replaceChildren(...children){this.children=children;}
  setAttribute(name,value){this.attributes.set(name,String(value));}
  removeAttribute(name){this.attributes.delete(name);if(name==='value')this.value=0;}
}
const elements=new Map();
const element=id=>{if(!elements.has(id))elements.set(id,new Element(id));return elements.get(id);};
const notices=[new Element(),new Element()];
const listeners={};
const requests=[];
let handler=null;
let confirmAnswer=true;
const confirmations=[];
const initial=()=>({ok:true,managed:false,version:'1.1',download_base:'https://oss-v1-sq1.fuukir.cn/DL/Meridian',components:['base','quic','tun'].map(id=>({id,name:id,installed:false,enabled:false,auto_start:false,running:false,pid:null,size_bytes:1048576,installed_size_bytes:0,version:'1.1',directory:'/mnt/storage/meridian',last_error:'',download_available:true})),tun:{interface_name:'meridian0',stack:'system',auto_route:true,strict_route:true}});
let state=initial();
const directories=[{path:'/mnt/storage',free_bytes:16*1048576,total_bytes:32*1048576,writable:true,persistent:true,reason:''},{path:'/tmp',free_bytes:16*1048576,total_bytes:32*1048576,writable:true,persistent:false,reason:'临时文件系统不可用'}];
const response=(data,status=200)=>({status,ok:status>=200&&status<300,json:async()=>structuredClone(data)});
const messages=[];
const timers=new Map();let timerSerial=0;
async function apiFetch(url,options={}){
  const body=options.body?JSON.parse(options.body):null;requests.push({url,method:options.method||'GET',body});
  if(handler){const handled=await handler(url,options,body);if(handled!==undefined)return handled;}
  if(url==='/api/components')return response(state);
  if(url==='/api/components/directories')return response({ok:true,directories});
  if(url==='/api/components/directory/check')return response({ok:true,path:body.path,requested_path:body.path,free_bytes:16*1048576,total_bytes:32*1048576,writable:true,persistent:true});
  if(url==='/api/components/install'){const item=state.components.find(x=>x.id===body.id);item.installed=true;item.directory=body.directory;item.installed_size_bytes=item.size_bytes;return response(state);}
  if(url==='/api/components/uninstall'){const item=state.components.find(x=>x.id===body.id);Object.assign(item,{installed:false,installation_recorded:false,enabled:false,auto_start:false,running:false,pid:null,installed_size_bytes:0,download:null});return response(state);}
  if(url==='/api/components/config'){const item=state.components.find(x=>x.id===body.id);Object.assign(item,body);if(body.enabled!==undefined){item.running=body.enabled;item.pid=body.enabled?1234:null;if(item.id==='base'&&body.enabled)state.managed=true;}return response(state);}
  if(url==='/api/components/tun'){state.tun={...body};return response(state);}
  throw new Error('Unexpected request '+url);
}
const context=vm.createContext({console,window:{addEventListener(){},confirm:message=>{confirmations.push(message);return confirmAnswer;}},document:{hidden:false,getElementById:element,createElement:()=>new Element(),querySelectorAll:selector=>selector==='[data-component-notice]'?notices:[],addEventListener:(type,listener)=>(listeners[type]??=[]).push(listener)},element,apiFetch,structuredClone,setTimeout:(callback,delay)=>{const id=++timerSerial;timers.set(id,{callback,delay});return id;},clearTimeout:id=>timers.delete(id),esc:value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),toast:message=>messages.push(message)});
const root=path.resolve(__dirname,'..');
vm.runInContext(fs.readFileSync(path.join(root,'src/mihomo-ui.js'),'utf8'),context,{filename:'mihomo-ui.js'});
vm.runInContext('const pendingOperations=new Map();let mihomoSavePromise=null,mihomoSettings=null,programMaintenanceBusy=false;mhLastStatus={redirect_enabled:false};',context);
vm.runInContext(fs.readFileSync(path.join(root,'src/components-ui.js'),'utf8'),context,{filename:'components-ui.js'});
const run=source=>vm.runInContext(source,context);
function accept(){context.fixture=structuredClone(state);run('acceptComponentState(fixture)');}
function reset(){state=initial();requests.length=0;messages.length=0;confirmations.length=0;confirmAnswer=true;handler=null;timers.clear();context.document.hidden=false;run("componentState=null;componentBusy=false;componentUncertain=false;componentReadFailed=false;componentLoading=null;componentLastRead=0;componentConfirmation='';componentUninstallConfirmation='';componentTunDirty=false;componentInstalling='';componentProgressTimer=null;componentProgressReading=false;componentProgressReadFailed=false;componentDirectoryDrafts.clear();pendingOperations.clear();mhLastStatus={redirect_enabled:false};");accept();}
function runningBase(){state.managed=true;Object.assign(state.components[0],{installed:true,enabled:true,running:true,pid:1234});accept();}
const writes=url=>requests.filter(request=>request.url===url);
const flush=()=>new Promise(setImmediate);

(async()=>{
  reset();
  for(const id of ['base','quic','tun']){assert(element('component-'+id+'-enabled').disabled);assert(element('component-'+id+'-autostart').disabled);assert.equal(element('component-'+id+'-size').textContent,'1.0 MiB');}
  assert.equal(element('component-base-required-space').textContent,'9.0 MiB','required space is one artifact plus the safety reserve');
  assert.equal(run('componentBytes(null)'),'—');assert.equal(run('componentBytes(-1)'),'—');assert.equal(run('componentBytes(1073741824)'),'1.0 GiB');
  await run("changeComponentSetting('base','enabled',true)");assert.equal(requests.length,0);
  assert.equal(element('legacy-core-controls').hidden,false);
  console.log('PASS missing components: disabled run/autostart, size display, legacy service remains available');

  await run('loadComponentDirectories()');
  const options=element('component-base-preset').children;
  assert.equal(options.length,3);assert.equal(options[1].disabled,false);assert.match(options[1].textContent,/16.0 MiB.*32.0 MiB/);assert.equal(options[2].disabled,true);
  console.log('PASS storage candidates: available and total space, persistent/writable gating');

  reset();element('component-base-directory').value='/mnt/storage/meridian';run("componentDirectoryChanged('base','/mnt/storage/meridian')");
  assert.equal(await run("checkComponentDirectory('base')"),true);assert.equal(element('component-base-install').disabled,false);assert.match(element('component-base-space').textContent,/可用 16.0 MiB \/ 共 32.0 MiB/);
  run("componentDirectoryChanged('base','/tmp')");assert.equal(element('component-base-install').disabled,true);assert.equal(run("componentDirectoryDraft('base').check"),null);
  console.log('PASS directory validation: successful probe enables download, editing invalidates the old result');

  reset();state.components[0].installed=true;state.components[0].directory='/mnt/storage/meridian';state.components[0].installed_size_bytes=1048576;accept();
  element('component-base-directory').value='/mnt/storage/meridian';run("componentDirectoryChanged('base','/mnt/storage/meridian')");
  handler=async(url,_options,body)=>url==='/api/components/directory/check'?response({ok:true,path:body.path,free_bytes:1,total_bytes:32*1048576,writable:true,persistent:true,cache_available:body.id==='base'&&body.path==='/mnt/storage/meridian'}):undefined;
  await run("checkComponentDirectory('base')");assert.equal(run("componentCanInstall('base')"),true);assert.deepEqual(writes('/api/components/directory/check')[0].body,{path:'/mnt/storage/meridian',id:'base'});
  assert.match(element('component-base-space').textContent,/已校验本地缓存/);assert.equal(element('component-base-space').classList.contains('error-text'),false);assert.equal(element('component-base-install').textContent,'从本地缓存安装');
  state.components[0].download_available=false;accept();assert.equal(run("componentCanInstall('base')"),true,'verified local cache does not require an available download');
  await run("installComponent('base')");assert.deepEqual(writes('/api/components/install')[0].body,{id:'base',directory:'/mnt/storage/meridian',proxy:false,cache_only:true});
  element('component-base-directory').value='/mnt/other';run("componentDirectoryChanged('base','/mnt/other')");await run("checkComponentDirectory('base')");assert.equal(run("componentCanInstall('base')"),false);assert.match(element('component-base-space').textContent,/空间不足/);assert(element('component-base-space').classList.contains('error-text'));
  console.log('PASS low-space cache reuse: only hash-verified cache permits local installation, sends cache-only mode and explains download space limits');

  reset();state.components[0].installed=true;accept();element('component-base-directory').value='/mnt/storage/meridian';run("componentDirectoryChanged('base','/mnt/storage/meridian')");
  handler=async(url,_options,body)=>url==='/api/components/directory/check'?response({ok:true,path:body.path,free_bytes:1,total_bytes:32*1048576,writable:true,persistent:true,cache_available:false}):undefined;
  await run("checkComponentDirectory('base')");assert.equal(run("componentCanInstall('base')"),false,'an installed record does not prove the artifact still matches its hash');
  await run("installComponent('base')");assert.equal(writes('/api/components/install').length,0);
  console.log('PASS stale cache: installed metadata cannot bypass hash verification or low-space download limits');

  reset();element('component-base-directory').value='/mnt/storage/meridian';run("componentDirectoryChanged('base','/mnt/storage/meridian')");
  handler=async(url,_options,body)=>url==='/api/components/directory/check'?response({ok:true,path:body.path,free_bytes:1,total_bytes:32*1048576,writable:true,persistent:true,cache_available:true}):url==='/api/components/install'?response({ok:false,error:'本地组件缓存不存在，未连接下载服务'},400):undefined;
  await run("installComponent('base')");assert.equal(writes('/api/components/install').length,1);assert.equal(writes('/api/components/install')[0].body.cache_only,true);assert.match(element('component-base-progress-text').textContent,/缓存不存在/);assert.equal(run('componentLocked()'),false);
  console.log('PASS disappearing cache: local-only failures remain visible and unlock controls without an automatic retry');

  reset();element('component-base-directory').value='/mnt/link';run("componentDirectoryChanged('base','/mnt/link')");
  handler=async url=>url==='/api/components/directory/check'?response({ok:true,path:'/mnt/storage/meridian',requested_path:'/mnt/link',free_bytes:16*1048576,total_bytes:32*1048576,writable:true,persistent:true}):undefined;
  assert.equal(await run("checkComponentDirectory('base')"),true);assert.equal(element('component-base-directory').value,'/mnt/storage/meridian');assert.equal(run("componentCanInstall('base')"),true);
  console.log('PASS canonical directory: download uses the path verified by the backend');

  reset();let releaseProbe;handler=async url=>url==='/api/components/directory/check'?new Promise(resolve=>releaseProbe=resolve):undefined;
  element('component-base-directory').value='/mnt/old';run("componentDirectoryChanged('base','/mnt/old')");const probe=run("checkComponentDirectory('base')");await flush();
  element('component-base-directory').value='/mnt/new';run("componentDirectoryChanged('base','/mnt/new')");
  releaseProbe(response({ok:true,path:'/mnt/old',free_bytes:16*1048576,total_bytes:32*1048576,writable:true,persistent:true}));await probe;
  assert.equal(element('component-base-directory').value,'/mnt/new');assert.equal(run("componentDirectoryDraft('base').check"),null);assert(element('component-base-install').disabled);
  console.log('PASS stale storage response: a late probe cannot approve or overwrite a newer path');

  reset();element('component-base-directory').value='/mnt/storage/meridian';run("componentDirectoryChanged('base','/mnt/storage/meridian')");
  await run("installComponent('base')");assert.equal(writes('/api/components/install').length,1);assert.deepEqual(writes('/api/components/install')[0].body,{id:'base',directory:'/mnt/storage/meridian',proxy:false});assert.equal(state.managed,false);assert.equal(state.components[0].running,false);
  element('components-proxy').checked=true;await run("checkComponentDirectory('base')");await run("installComponent('base')");assert.equal(writes('/api/components/install')[1].body.proxy,true);
  console.log('PASS install transport: explicit direct/proxy selection, installing does not activate or replace the service');

  reset();state.components[0].download={phase:'downloading',received_bytes:524288,total_bytes:1048576,bytes_per_second:262144,error:''};accept();
  assert.equal(element('component-base-progress').value,50);assert.match(element('component-base-progress-text').textContent,/50.0%.*512.0 KiB.*1.0 MiB.*256.0 KiB[/]s/);assert.equal(element('component-base-download-status').attributes.get('aria-busy'),'true');assert(element('component-quic-check').disabled);
  handler=async url=>{if(url==='/api/components')throw new Error('offline');};await run('pollComponentProgress()');assert.match(element('component-base-progress-text').textContent,/连接中断，等待更新/);assert.equal(element('component-base-progress').value,50);assert([...timers.values()].some(timer=>timer.delay>=1600),'progress polling backs off after a failed read');
  handler=null;state.components[0].download={...state.components[0].download,phase:'saving'};await run('pollComponentProgress()');assert.equal(element('component-base-progress-text').textContent,'正在保存组件文件…');assert.equal(element('component-base-progress').value,0,'disk sync uses indeterminate progress');assert.equal(element('component-base-download-status').attributes.get('aria-busy'),'true');assert.equal(element('component-quic-check').disabled,true);
  handler=null;state.components[0].download={...state.components[0].download,phase:'verifying'};await run('pollComponentProgress()');assert.equal(element('component-base-progress-text').textContent,'正在校验组件…');
  Object.assign(state.components[0],{installed:true,installed_size_bytes:1048576,download:{...state.components[0].download,phase:'completed'}});await run('pollComponentProgress()');
  assert.equal(element('component-base-progress').value,100);assert.equal(element('component-base-progress-text').textContent,'安装完成');assert.equal(element('component-base-download-status').attributes.get('aria-busy'),'false');assert.equal(element('component-quic-check').disabled,false);assert.equal(run("componentById('base').installed"),true);
  state.components[0].download={phase:'downloading',received_bytes:128,total_bytes:0,bytes_per_second:0};accept();assert.equal(element('component-base-progress').value,0,'unknown total removes the explicit progress value');
  run('componentProgressTimer=null');timers.clear();context.document.hidden=true;run('scheduleComponentProgress()');assert.equal(timers.size,0,'hidden documents do not poll download progress');
  console.log('PASS live progress: transferred bytes and speed, reconnect status, verification, final snapshot, indeterminate totals and background pause');

  reset();element('component-base-directory').value='/mnt/storage/meridian';run("componentDirectoryChanged('base','/mnt/storage/meridian')");await run("checkComponentDirectory('base')");
  let finishInstallation;handler=async url=>url==='/api/components/install'?new Promise(resolve=>finishInstallation=resolve):undefined;
  const delayedInstall=run("installComponent('base')");await flush();assert.equal(run('componentBusy'),true);
  state.components[0].download={phase:'saving',received_bytes:1048576,total_bytes:1048576,bytes_per_second:0,error:''};await run('pollComponentProgress()');assert.equal(run("componentDownloadActive(componentById('base').download)"),true);
  Object.assign(state.components[0],{installed:true,installed_size_bytes:1048576,download:{...state.components[0].download,phase:'completed'}});await run('pollComponentProgress()');
  assert.equal(run("componentById('base').installed"),true,'terminal snapshot updates installation state before the delayed mutation response');assert.equal(element('component-base-progress-text').textContent,'安装完成');assert.equal(run('componentLocked()'),true,'terminal progress does not authorize overlapping writes');
  finishInstallation(response(state));await delayedInstall;assert.equal(run('componentLocked()'),false);assert.equal(element('component-base-enabled').disabled,false);
  console.log('PASS delayed operation result: completed progress refreshes installed state immediately while mutation safety lock remains');

  reset();element('component-base-directory').value='/mnt/storage/meridian';run("componentDirectoryChanged('base','/mnt/storage/meridian')");await run("checkComponentDirectory('base')");await run("installComponent('base')");

  requests.length=0;assert(element('component-base-autostart').disabled);assert.match(element('component-base-autostart').title,/完成切换/);await run("changeComponentSetting('base','auto_start',true)");assert.equal(requests.length,0);
  await run("changeComponentSetting('base','enabled',true)");assert.equal(requests.length,0);assert.equal(element('component-base-confirmation').hidden,false);run('cancelComponentEnable()');assert.equal(element('component-base-confirmation').hidden,true);
  await run("changeComponentSetting('base','enabled',true)");await run('confirmComponentEnable()');assert.equal(writes('/api/components/config').length,1);assert.equal(state.managed,true);assert.equal(element('legacy-core-controls').hidden,true);assert.equal(element('component-base-pid').textContent,'PID 1234');
  console.log('PASS first activation: explicit confirmation, independent process state, legacy controls hidden only after migration');

  reset();assert.equal(element('component-quic-uninstall').hidden,true);state.components[1].installed=true;state.components[1].auto_start=true;accept();
  assert.equal(element('component-quic-uninstall').hidden,false);assert.equal(element('component-quic-uninstall').disabled,false);
  run("beginComponentUninstall('quic')");assert.equal(requests.length,0);assert.equal(element('component-quic-uninstall-confirmation').hidden,false);assert.equal(confirmations.length,0);
  run('cancelComponentUninstall()');assert.equal(element('component-quic-uninstall-confirmation').hidden,true);await run('confirmComponentUninstall()');assert.equal(writes('/api/components/uninstall').length,0);
  run("beginComponentUninstall('quic')");confirmAnswer=false;await run('confirmComponentUninstall()');assert.equal(writes('/api/components/uninstall').length,0);assert.match(confirmations[0],/再次确认.*卸载.*QUIC/);
  confirmAnswer=true;await run('confirmComponentUninstall()');assert.equal(writes('/api/components/uninstall').length,1);assert.deepEqual(writes('/api/components/uninstall')[0].body,{id:'quic',confirmed:true});assert.equal(state.components[1].installed,false);assert.equal(state.components[1].auto_start,false);assert.equal(element('component-quic-uninstall').hidden,true);assert.match(element('components-status').textContent,/已卸载，配置已保留/);
  console.log('PASS uninstall confirmations: installed-only control, first warning and cancel, separate final warning, confirmed request and refreshed state');

  reset();runningBase();assert(element('component-base-uninstall').disabled);run("beginComponentUninstall('base')");assert.equal(writes('/api/components/uninstall').length,0);assert.match(element('components-status').textContent,/先停止/);
  Object.assign(state.components[0],{enabled:false,running:false});Object.assign(state.components[1],{installed:true,auto_start:true});accept();assert(element('component-base-uninstall').disabled);run("beginComponentUninstall('base')");assert.match(element('components-status').textContent,/QUIC.*TUN.*开机自启/);
  state.components[1].auto_start=false;accept();run("beginComponentUninstall('base')");Object.assign(state.components[1],{enabled:true,running:true});accept();await run('confirmComponentUninstall()');assert.equal(confirmations.length,0);assert.equal(writes('/api/components/uninstall').length,0,'dependencies are rechecked immediately before confirmation');
  Object.assign(state.components[1],{enabled:false,running:false});accept();run("beginComponentUninstall('base')");handler=async url=>url==='/api/components/uninstall'?response({ok:false,error:'组件目录不可用，请挂载原存储后再卸载。'},409):undefined;await run('confirmComponentUninstall()');assert.match(element('components-status').textContent,/挂载原存储/);assert.equal(run('componentUncertain'),false);assert.equal(element('component-base-uninstall').disabled,false);
  console.log('PASS uninstall safety: running targets and active dependents blocked, stale confirmation rechecked, backend storage errors visible');

  for(const error of ['组件文件不存在，请重新下载','组件文件不完整，请重新下载']){
    reset();state.managed=true;
    Object.assign(state.components[0],{installed:false,installation_recorded:true,enabled:true,auto_start:true,last_error:error});
    Object.assign(state.components[1],{installed:false,installation_recorded:true,enabled:true,auto_start:true,last_error:error});accept();
    assert.equal(element('component-base-state').textContent,'安装异常');assert.equal(element('component-quic-state').textContent,'安装异常');
    assert.equal(element('component-quic-uninstall').hidden,false);assert.equal(element('component-quic-uninstall').disabled,true);
    assert.equal(element('component-base-enabled').disabled,true,'broken base still waits for dependents to stop');
    assert.equal(element('component-base-autostart').disabled,true,'broken base still protects dependent autostart');
    assert.equal(element('component-quic-enabled').disabled,false,'broken dependent can clear an old enabled intent');
    assert.equal(element('component-quic-autostart').disabled,false,'broken dependent can clear an old autostart intent');
    await run("changeComponentSetting('base','enabled',false)");await run("changeComponentSetting('base','auto_start',false)");assert.equal(writes('/api/components/config').length,0);
    await run("changeComponentSetting('quic','enabled',false)");await run("changeComponentSetting('quic','auto_start',false)");
    assert.deepEqual(writes('/api/components/config').map(request=>request.body),[{id:'quic',enabled:false},{id:'quic',auto_start:false}]);
    assert.equal(element('component-quic-enabled').disabled,true);assert.equal(element('component-quic-autostart').disabled,true);
    const stoppedWrites=writes('/api/components/config').length;await run("changeComponentSetting('quic','enabled',true)");await run("changeComponentSetting('quic','auto_start',true)");assert.equal(writes('/api/components/config').length,stoppedWrites,'broken files cannot be enabled or scheduled');
    assert.equal(element('component-quic-uninstall').disabled,false);run("beginComponentUninstall('quic')");assert.equal(element('component-quic-uninstall-confirmation').hidden,false);await run('confirmComponentUninstall()');
    assert.deepEqual(writes('/api/components/uninstall')[0].body,{id:'quic',confirmed:true});assert.equal(element('component-quic-uninstall').hidden,true);
    await run("changeComponentSetting('base','enabled',false)");await run("changeComponentSetting('base','auto_start',false)");assert.equal(element('component-base-uninstall').disabled,false);
    run("beginComponentUninstall('base')");await run('confirmComponentUninstall()');assert.deepEqual(writes('/api/components/uninstall')[1].body,{id:'base',confirmed:true});
    assert.equal(element('component-base-uninstall').hidden,true);
  }
  reset();Object.assign(state.components[2],{installed:true,installation_recorded:false});accept();assert.equal(element('component-tun-uninstall').hidden,true);run("beginComponentUninstall('tun')");await run('confirmComponentUninstall()');assert.equal(writes('/api/components/uninstall').length,0,'an explicit absent record cannot authorize uninstall');
  console.log('PASS broken installations: missing and corrupt files retain stop/uninstall controls, forbid enable, and preserve dependency ordering');

  reset();state.components[1].installed=true;accept();await run("changeComponentSetting('quic','enabled',true)");assert.equal(requests.length,0);assert.match(element('components-status').textContent,/基础代理组/);
  runningBase();assert(element('component-quic-autostart').disabled);await run("changeComponentSetting('quic','auto_start',true)");assert.equal(requests.length,0);assert.match(element('components-status').textContent,/基础代理组的开机自启/);
  await run("changeComponentSetting('base','auto_start',true)");assert.equal(element('component-quic-autostart').disabled,false);await run("changeComponentSetting('quic','auto_start',true)");assert.deepEqual(writes('/api/components/config')[1].body,{id:'quic',auto_start:true});assert.equal(state.components[1].enabled,false);
  assert(element('component-base-autostart').disabled);const startupWrites=writes('/api/components/config').length;await run("changeComponentSetting('base','auto_start',false)");assert.equal(writes('/api/components/config').length,startupWrites);assert.match(element('components-status').textContent,/先关闭.*开机自启/);
  await run("changeComponentSetting('quic','enabled',true)");assert.equal(element('component-base-enabled').disabled,true);assert.match(element('component-base-enabled').title,/先关闭/);
  const runningWrites=writes('/api/components/config').length;await run("changeComponentSetting('base','enabled',false)");assert.equal(writes('/api/components/config').length,runningWrites);
  console.log('PASS dependencies and startup: base must run first, autostart is independent, active dependents protect base');

  reset();runningBase();state.components[2].installed=true;run('mhLastStatus.redirect_enabled=true');accept();assert(element('component-tun-enabled').disabled);assert(element('component-tun-autostart').disabled);await run("changeComponentSetting('tun','auto_start',true)");await run("changeComponentSetting('tun','enabled',true)");assert.equal(requests.length,0);assert.match(element('components-status').textContent,/关闭 LAN/);
  run('mhLastStatus.redirect_enabled=false');accept();await run("changeComponentSetting('tun','enabled',true)");assert.equal(state.components[2].running,true);
  state.components[0].running=false;accept();assert.equal(element('component-tun-enabled').disabled,false);await run("changeComponentSetting('tun','enabled',false)");assert.equal(state.components[2].running,false);
  state.components[2].auto_start=true;accept();assert.equal(run('componentRequireLanRedirect()'),false);assert(element('mh-redirect-enabled').disabled);assert.match(element('mh-transparent-btn').title,/TUN/);state.components[2].auto_start=false;accept();assert.equal(run('componentRequireLanRedirect()'),true);
  element('mh-enabled').checked=true;state.managed=true;accept();assert(element('mh-enabled').disabled);assert(element('mh-core-start').disabled);assert(element('mh-core-stop').disabled);assert.match(element('mh-enabled').title,/基础代理组/);assert.equal(element('mh-enabled').checked,true,'legacy enabled state must remain aligned with component enabled state, independent of auto-start');
  console.log('PASS TUN capture: REDIRECT conflict blocked, unavailable base never prevents stopping a dependent');

  reset();runningBase();state.components[2].installed=true;accept();
  element('component-quic-directory').value='/mnt/custom';run("componentDirectoryChanged('quic','/mnt/custom')");element('component-tun-interface').value='customtun';run('componentTunDirty=true');
  state.components[1].directory='/mnt/server';state.tun.interface_name='servertun';accept();assert.equal(element('component-quic-directory').value,'/mnt/custom');assert.equal(element('component-tun-interface').value,'customtun');
  await run('saveComponentTun()');assert.equal(state.tun.interface_name,'customtun');assert.equal(run('componentTunDirty'),false);
  element('component-tun-interface').value='meridian.tap';run("componentTunDirty=true");const tunWritesBeforeDot=writes('/api/components/tun').length;await run('saveComponentTun()');assert.equal(writes('/api/components/tun').length,tunWritesBeforeDot+1,'TUN interface dots are allowed to match backend validation');assert.equal(state.tun.interface_name,'meridian.tap');
  for(const invalid of ['lo','.meridian','bad/name','meridian-interface-too-long']){element('component-tun-interface').value=invalid;await run('saveComponentTun()');}assert.equal(writes('/api/components/tun').length,tunWritesBeforeDot+1);assert.match(element('components-status').textContent,/15 个字符/);
  console.log('PASS drafts: polling preserves custom directories and TUN edits, successful save updates the baseline');

  reset();runningBase();let releaseWrite;handler=async url=>url==='/api/components/config'?new Promise(resolve=>releaseWrite=resolve):undefined;
  const write=run("changeComponentSetting('base','auto_start',true)");await flush();await run("changeComponentSetting('base','auto_start',false)");assert.equal(writes('/api/components/config').length,1);assert(element('component-base-enabled').disabled);
  state.components[0].auto_start=true;releaseWrite(response(state));await write;assert.equal(element('component-base-autostart').checked,true);
  console.log('PASS concurrent writes: running mutations disable controls and cannot be submitted twice');

  reset();runningBase();let releaseRead;handler=async url=>url==='/api/components'?new Promise(resolve=>releaseRead=resolve):undefined;
  const read=run('loadComponents(true)');await flush();assert(element('component-base-autostart').disabled);await run("changeComponentSetting('base','auto_start',true)");assert.equal(writes('/api/components/config').length,0,'a stale in-flight state read must not overlap a mutation');
  releaseRead(response(state));await read;assert.equal(element('component-base-autostart').disabled,false);await run("changeComponentSetting('base','auto_start',true)");assert.equal(writes('/api/components/config').length,1);
  console.log('PASS state reads: controls wait for the current snapshot before starting a mutation');

  reset();runningBase();handler=async url=>{if(url==='/api/components/config')throw new Error('连接中断，操作结果待确认。请获取状态，勿重复提交');};
  await run("changeComponentSetting('base','auto_start',true)");assert.equal(run('componentUncertain'),true);assert(element('component-base-enabled').disabled);
  handler=null;await run('loadComponents(true)');assert.equal(run('componentUncertain'),false);assert.equal(element('component-base-enabled').disabled,false);
  run("pendingOperations.set('a'.repeat(32),{kind:'components'});renderComponentControls()");assert(element('component-base-enabled').disabled);await run('loadComponents(true)');assert(element('component-base-enabled').disabled);
  for(const kind of ['maintenance','settings','core','quanx','ads']){context.pendingKind=kind;run("pendingOperations.clear();pendingOperations.set('b'.repeat(32),{kind:pendingKind});renderComponentControls()");assert(element('component-base-enabled').disabled);const before=requests.length;await run("changeComponentSetting('base','enabled',false)");assert.equal(requests.length,before);}
  console.log('PASS uncertain results: no repeat writes, explicit status recovery, accepted pending operations retain the lock');

  reset();element('component-base-directory').value='/mnt/storage';run("componentDirectoryChanged('base','/mnt/storage')");handler=async url=>url==='/api/components/directory/check'?response({ok:true,path:'/mnt/storage',free_bytes:1,total_bytes:2,writable:true,persistent:true}):undefined;
  await run("installComponent('base')");assert.equal(writes('/api/components/install').length,0);assert(element('component-base-install').disabled);
  handler=async url=>url==='/api/components/directory/check'?response({ok:true,path:'/mnt/storage',free_bytes:16*1048576,total_bytes:32*1048576,writable:false,persistent:true,reason:'只读目录'}):undefined;
  await run("checkComponentDirectory('base')");assert.match(element('component-base-space').textContent,/只读目录/);assert(element('component-base-install').disabled);
  state.components[0].download_available=false;accept();assert(element('component-base-install').disabled);
  console.log('PASS install limits: insufficient space, read-only directories and missing architecture artifacts block download');

  reset();state.managed=true;accept();assert.equal(notices[0].hidden,false);assert.match(notices[0].textContent,/未安装/);assert.equal(run('componentRequireBase()'),false);assert.equal(element('mh-transparent-btn').disabled,true);
  runningBase();assert.equal(notices[0].hidden,true);assert.equal(run('componentRequireBase()'),true);assert.equal(element('mh-transparent-btn').disabled,false,'starting base immediately restores the LAN button');
  run('mhBusy=true;applyComponentAvailability()');assert(element('mh-transparent-btn').disabled,'a component refresh cannot unlock an in-flight LAN operation');run('mhBusy=false;applyComponentAvailability()');assert.equal(element('mh-transparent-btn').disabled,false);
  console.log('PASS feature availability: component mode blocks unavailable base functions and explains recovery');

  reset();assert.equal(run("componentNodeAvailable({node_type:'Hysteria2'})"),true);runningBase();
  for(const type of ['Hysteria2','HY2','TUIC','hysteria-2']){context.nodeFixture={node_type:type};assert.equal(run('componentNodeAvailable(nodeFixture)'),false);assert.equal(run('componentNodeUnavailableReason(nodeFixture)'),'需启用 QUIC 组');}
  assert.equal(run("componentNodeAvailable({node_type:'Shadowsocks'})"),true);Object.assign(state.components[1],{installed:true,enabled:true,running:true});accept();assert.equal(run("componentNodeAvailable({node_type:'TUIC'})"),true);
  state.components[1].running=false;accept();assert.equal(run("componentNodeAvailable({node_type:'TUIC'})"),false);
  run("mhRuntime.nodes=[{name:'QUIC node',node_type:'TUIC'},{name:'TCP node',node_type:'Shadowsocks'}];mhRuntime.groups=[{name:'PROXY',selected:'Nested'},{name:'Nested',selected:'QUIC node'},{name:'Cycle A',selected:'Cycle B'},{name:'Cycle B',selected:'Cycle A'}]");assert.equal(run("componentNodeAvailable('PROXY')"),false);assert.equal(run("componentNodeUnavailableReason('PROXY')"),'需启用 QUIC 组');assert.equal(run("componentNodeAvailable('Cycle A')"),true,'cyclic groups terminate without freezing the page');run("mhRuntime.groups[1].selected='TCP node'");assert.equal(run("componentNodeAvailable('PROXY')"),true);
  console.log('PASS node capabilities: legacy compatibility, HY2/TUIC require running QUIC, base protocols remain available');

  reset();runningBase();run("mhCurrentTab='policies';mhRuntime.nodes=[{name:'HY2 test',node_type:'Hysteria2'},{name:'SS test',node_type:'Shadowsocks'}];mhRuntime.groups=[{name:'PROXY',group_type:'Selector',selected:'SS test',members:['HY2 test','SS test']}];renderMihomoCandidates();renderMihomoNodes();");
  assert.match(element('mh-policy-candidates').innerHTML,/data-name="HY2 test" disabled/);assert.match(element('mh-policy-candidates').innerHTML,/需启用 QUIC 组/);assert.match(element('mh-nodes').innerHTML,/data-name="HY2 test" disabled/);await run("selectMihomoNode('HY2 test')");context.testButton={dataset:{name:'HY2 test'}};await run('testMihomoNode(testButton)');assert.equal(requests.length,0);
  Object.assign(state.components[1],{installed:true,enabled:true,running:true});accept();assert(!element('mh-policy-candidates').innerHTML.includes('data-name="HY2 test" disabled'));run("mhCurrentTab='overview'");
  console.log('PASS node actions: policy and node tables explain unavailable QUIC, handlers reject bypasses, status changes refresh candidates');

  reset();runningBase();run("mihomoSettings={binary_path:'/legacy/draft',enabled:false};function acceptSavedMihomoSettings(){element('mh-binary').value='/legacy/draft';element('mh-enabled').checked=false;}");
  state.settings={binary_path:'/mnt/storage/managed-base',enabled:true};accept();assert.equal(element('mh-binary').value,state.settings.binary_path);assert.equal(element('mh-enabled').checked,true);assert.equal(run('mihomoSettings.binary_path'),state.settings.binary_path);assert.equal(run('mihomoSettings.enabled'),true);
  console.log('PASS migration: hidden legacy path and run drafts cannot override component-owned settings');

  run('mihomoSavePromise=Promise.resolve();renderComponentControls()');assert(element('component-base-enabled').disabled);const crossWrites=requests.length;await run("changeComponentSetting('base','enabled',false)");assert.equal(requests.length,crossWrites);run('mihomoSavePromise=null;renderComponentControls()');assert.equal(element('component-base-enabled').disabled,false);
  console.log('PASS shared settings: component changes wait for network settings and related accepted operations');
  run('programMaintenanceBusy=true;renderComponentControls()');assert(element('component-base-enabled').disabled);const maintenanceWrites=requests.length;await run("changeComponentSetting('base','enabled',false)");assert.equal(requests.length,maintenanceWrites);run('programMaintenanceBusy=false;renderComponentControls()');assert.equal(element('component-base-enabled').disabled,false);
  console.log('PASS program maintenance: component changes wait for direct cache/default operations');

  const dashboard=fs.readFileSync(path.join(root,'src/dashboard.js'),'utf8'),html=fs.readFileSync(path.join(root,'src/ui.html'),'utf8');
  for(const route of ['install','uninstall','config','tun'])assert(dashboard.includes("'/api/components/"+route+"':'components'"));
  assert(dashboard.includes("(kind==='components'||kind==='maintenance')?'/api/components'"));assert(dashboard.includes("(kind==='components'||kind==='maintenance')&&Array.isArray(data.components)&&typeof acceptComponentState"));assert(dashboard.includes("if(input.closest('#components-panel'))continue"));
  assert(html.indexOf('/components-ui.js')<html.indexOf('/dashboard.js'));assert(html.includes('components-proxy" type="checkbox">'));assert(!html.includes('components-proxy" type="checkbox" checked'));
  assert(html.includes('<script src="/components-ui.js" defer></script><script src="/dashboard.js" defer></script>'));
  assert(html.includes('mh-clear-download-proxy'));assert(dashboard.includes("delete s.download_proxy_configured"));
  console.log('PASS integration: operation refresh/recovery, independent form draft, script order and safe proxy controls');
  console.log('All component UI test groups passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
