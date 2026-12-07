let securitySettings = null;
async function openSecuritySettings() {
  try {
    const response = await apiFetch('/api/security/settings');
    securitySettings = await response.json();
    const s=securitySettings;
    for(const key of ['entry_path','bound_domain','captcha_id','max_failures','lock_minutes','https_port','wan_interface']) document.getElementById('sec-'+key).value=s[key];
    for(const key of ['disguise_login','high_risk_command_guard','captcha_enabled','public_enabled']) document.getElementById('sec-'+key).checked=!!s[key];
    for(const key of ['current_password','captcha_key','certificate_pem','private_key_pem']) document.getElementById('sec-'+key).value='';
    document.getElementById('sec-regenerate_certificate').checked=false;
    document.getElementById('sec-next').hidden=true;
    document.getElementById('sec-error').textContent='';
    document.getElementById('sec-state').textContent=s.listener_status;
    document.getElementById('sec-key-state').textContent=s.captcha_key_configured?'Key 已保存。留空保留原值。':'尚未配置 GeeTest Key。';
    document.getElementById('sec-cert-state').textContent=(s.certificate_auto?'10 年自签证书':'自定义证书')+' · SHA-256: '+s.certificate_sha256;
    document.getElementById('sec-password-state').textContent=s.public_password_ready?'已设置强密码。':'开启公网访问前，请设置至少 12 位、包含两类字符的密码。';
    document.getElementById('security-modal').classList.add('open');
  } catch(e) { toast('读取安全设置失败'); }
}
function closeSecuritySettings(){document.getElementById('security-modal').classList.remove('open');for(const key of ['current_password','captcha_key','certificate_pem','private_key_pem'])document.getElementById('sec-'+key).value='';}
function randomSecurityPath(){const bytes=new Uint8Array(16);crypto.getRandomValues(bytes);document.getElementById('sec-entry_path').value=Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');}
async function saveSecuritySettings(){
  const button=document.getElementById('sec-save'),error=document.getElementById('sec-error');
  error.textContent='';const p={};
  for(const key of ['entry_path','bound_domain','captcha_id','captcha_key','current_password','certificate_pem','private_key_pem','wan_interface']) p[key]=document.getElementById('sec-'+key).value;
  for(const key of ['max_failures','lock_minutes','https_port']) p[key]=Number(document.getElementById('sec-'+key).value);
  for(const key of ['disguise_login','high_risk_command_guard','captcha_enabled','public_enabled','regenerate_certificate']) p[key]=document.getElementById('sec-'+key).checked;
  p.clear_captcha_key=false;
  if(!p.current_password){error.textContent='请输入当前管理密码，确认保存';return;}
  const domain=p.bound_domain.trim()||location.hostname;
  const next='https://'+domain+':'+p.https_port+'/'+p.entry_path.trim().split('/').filter(Boolean).join('/')+'/';
  button.disabled=true;
  window.securityNavigationPending=true;
  try{p.captcha=await managementProof();const r=await apiFetch('/api/security/settings',{method:'POST',allowReauthFailure:true,headers:{'Content-Type':'application/json'},body:JSON.stringify(p)});const d=await r.json();if(!r.ok||!d.ok){window.securityNavigationPending=false;error.textContent=d.error||'保存失败';return;}
    // Domain/path changes invalidate this address and all existing sessions.
    document.getElementById('sec-current_password').value='';document.getElementById('sec-captcha_key').value='';document.getElementById('sec-private_key_pem').value='';
    const link=document.getElementById('sec-next');link.href=next;link.textContent=next;link.hidden=false;
    document.getElementById('sec-state').textContent='设置已保存。请通过下方入口重新登录。证书或端口变更约需 1 秒生效。';
    if(refreshTimer){clearInterval(refreshTimer);refreshTimer=null;}
  }catch(e){window.securityNavigationPending=false;error.textContent=e.message||'保存失败，请检查连接';}finally{button.disabled=false;}
}
