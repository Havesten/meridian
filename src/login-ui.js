'use strict';
(() => {
  const form = document.getElementById('login-form');
  const password = document.getElementById('password');
  const button = document.getElementById('submit');
  const message = document.getElementById('message');
  const description = document.getElementById('description');
  const confirmationField = document.getElementById('confirmation-field');
  const confirmation = document.getElementById('confirmation');
  let verification = null;
  let required = false;
  let setupRequired = false;
  let sending = false;
  async function request(path, body) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 18000);
    try {
      const response = await fetch(path, {method:body ? 'POST' : 'GET', credentials:'same-origin', cache:'no-store', signal:controller.signal, headers:body ? {'Content-Type':'application/json'} : {}, body:body ? JSON.stringify(body) : undefined});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || '验证失败，请重试');
      return data;
    } finally { clearTimeout(timer); }
  }
  async function submit(proof) {
    if (sending) return;
    sending = true;
    button.disabled = true;
    message.textContent = '';
    const secret = password.value;
    password.value = '';
    try {
      const result = await request('/api/auth/login', {password:secret, captcha:proof || null});
      if (!result.ok) throw new Error('验证失败，请重试');
      location.replace('/__ENTRY_PATH__/');
    } catch (error) {
      message.textContent = error.name === 'AbortError' || error instanceof TypeError ? '连接中断，请重试' : error.message;
      password.focus();
    } finally {
      sending = false;
      button.disabled = false;
      if (verification) verification.reset();
    }
  }
  async function initializePassword() {
    if (sending) return;
    if (password.value !== confirmation.value) {
      message.textContent = '两次输入的管理密码不一致';
      confirmation.focus();
      return;
    }
    sending = true;
    button.disabled = true;
    message.textContent = '';
    const secret = password.value;
    const repeated = confirmation.value;
    password.value = '';
    confirmation.value = '';
    try {
      const result = await request('/api/auth/bootstrap', {password:secret, confirmation:repeated});
      if (!result.ok) throw new Error('管理密码设置失败，请重试');
      location.replace('/__ENTRY_PATH__/');
    } catch (error) {
      message.textContent = error.name === 'AbortError' || error instanceof TypeError ? '连接中断，请重试' : error.message;
      password.focus();
    } finally {
      sending = false;
      button.disabled = false;
    }
  }
  form.addEventListener('submit', event => {
    event.preventDefault();
    if (sending || !password.value) return;
    if (setupRequired) {
      if (!confirmation.value) { confirmation.focus(); return; }
      initializePassword();
      return;
    }
    if (required) {
      if (verification) verification.showCaptcha();
      else message.textContent = '验证服务尚未就绪，请刷新页面';
    } else submit(null);
  });
  window.addEventListener('pagehide', () => { password.value = ''; confirmation.value = ''; });
  (async () => {
    try {
      const config = await request('/api/auth/config');
      required = !!config.captcha_enabled;
      setupRequired = !!config.password_setup_required;
      if (setupRequired) {
        description.textContent = '首次使用，请设置管理密码。至少 12 位，包含字母、数字或符号中的两类。';
        password.autocomplete = 'new-password';
        confirmationField.hidden = false;
        confirmation.disabled = false;
        confirmation.required = true;
        button.disabled = false;
        button.textContent = '设置密码并登录';
        return;
      }
      if (!required) { button.disabled = false; button.textContent = '登录'; return; }
      const script = document.createElement('script');
      script.src = 'https://static.geetest.com/v4/gt4.js';
      script.referrerPolicy = 'no-referrer';
      const timer = setTimeout(() => { message.textContent = '验证服务连接超时，请刷新页面'; }, 20000);
      script.onerror = () => { clearTimeout(timer); message.textContent = '验证服务加载失败，请刷新页面'; };
      script.onload = () => {
        if (typeof window.initGeetest4 !== 'function') { clearTimeout(timer); message.textContent = '验证服务加载失败，请刷新页面'; return; }
        window.initGeetest4({captchaId:config.captcha_id, product:'bind', language:'zho', protocol:'https://'}, object => {
          verification = object;
          object.onReady(() => { clearTimeout(timer); button.disabled = false; button.textContent = '验证并登录'; })
            .onSuccess(() => submit(object.getValidate()))
            .onError(() => { message.textContent = '验证服务异常，请刷新页面'; });
        });
      };
      document.head.appendChild(script);
    } catch (_) { message.textContent = '暂时无法连接，请刷新页面'; }
  })();
})();
