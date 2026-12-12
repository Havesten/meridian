'use strict';
(() => {
  try { document.documentElement.dataset.theme = localStorage.getItem('meridian_theme') === 'dark' ? 'dark' : 'light'; } catch (_) {}
  const element = id => document.getElementById(id);
  const form = element('connect-form');
  const password = element('terminal-password');
  const connectButton = element('connect-button');
  const disconnectButton = element('disconnect-button');
  const message = element('terminal-message');
  const stateBadge = element('connection-state');
  const terminalLabel = element('terminal-label');
  const terminalDot = element('terminal-dot');
  const keyButtons = Array.from(document.querySelectorAll('[data-key]'));
  const keys = {interrupt:'\x03',tab:'\t',escape:'\x1b',up:'\x1b[A',down:'\x1b[B',left:'\x1b[D',right:'\x1b[C'};
  const encoder = new TextEncoder();
  let terminal = null;
  let csrf = '';
  let session = null;
  let cursor = 0;
  let opening = false;
  let exchanging = false;
  let configured = false;
  let timer = 0;
  let queuedInput = '';
  let resizePending = false;
  let captcha = null;
  let captchaRequired = false;
  let generation = 0;
  let leaving = false;
  let idlePolls = 0;

  function notice(text) { message.textContent = text || ''; }
  function setState(label, connected) {
    stateBadge.textContent = label;
    stateBadge.classList.toggle('connected', connected);
    terminalDot.classList.toggle('connected', connected);
    terminalLabel.textContent = connected ? '本机 SSH · 127.0.0.1:22' : label;
    disconnectButton.disabled = !connected;
    password.disabled = connected || opening;
    connectButton.disabled = connected || opening || !configured || (captchaRequired && !captcha);
    keyButtons.forEach(button => { button.disabled = !connected; });
    if (terminal) terminal.options.disableStdin = !connected;
  }

  function encodeInput(text) {
    const bytes = encoder.encode(text);
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary);
  }

  async function writeOutput(encoded) {
    if (!encoded) return;
    if (typeof encoded !== 'string' || encoded.length > 1500000) throw new Error('终端输出超过接收上限，连接已停止');
    const binary = atob(encoded);
    const bytes = Uint8Array.from(binary, value => value.charCodeAt(0));
    await new Promise(resolve => terminal.write(bytes, resolve));
  }

  async function api(path, body, keepalive) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: body === undefined ? {} : {'Content-Type':'application/json','X-Terminal-Token':csrf},
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
        keepalive: !!keepalive
      });
      const text = await response.text();
      if (text.length > 2000000) throw new Error('响应超过上限，请重新连接');
      let data;
      try { data = JSON.parse(text); } catch (_) { throw new Error('设备返回了无效响应，请刷新页面'); }
      if (!response.ok) {
        if (response.status === 401 && (!data.error || data.error === 'unauthorized')) throw new Error('登录已过期，请返回管理面板重新登录');
        throw new Error(data.error || '请求被拒绝，请稍后重试');
      }
      return data;
    } catch (error) {
      if (error.name === 'AbortError' || error instanceof TypeError) throw new Error('连接中断，输入不会重发；请重新验证并连接');
      throw error;
    } finally { clearTimeout(timeout); }
  }

  function stopLocal(label) {
    const previous = session;
    session = null;
    generation++;
    clearTimeout(timer);
    timer = 0;
    queuedInput = '';
    resizePending = false;
    cursor = 0;
    setState(label || '已断开', false);
    return previous;
  }

  function closeSession(keepalive) {
    const id = stopLocal('已断开');
    if (id) return api('/api/terminal/close', {id}, keepalive).catch(() => {});
    return Promise.resolve();
  }

  function schedule(delay) {
    clearTimeout(timer);
    timer = 0;
    if (session && !exchanging) timer = setTimeout(exchange, delay);
  }

  async function exchange() {
    if (!session || exchanging) return;
    exchanging = true;
    const id = session;
    const version = generation;
    const input = queuedInput;
    queuedInput = '';
    const payload = {id,cursor,input:encodeInput(input)};
    if (resizePending) { payload.cols = terminal.cols; payload.rows = terminal.rows; resizePending = false; }
    try {
      const data = await api('/api/terminal/io', payload);
      if (generation !== version || session !== id) return;
      if (data.id !== id || !Number.isSafeInteger(data.cursor) || data.cursor < cursor) throw new Error('终端游标异常，请重新连接');
      await writeOutput(data.output);
      if (generation !== version || session !== id) return;
      idlePolls = data.output ? 0 : Math.min(idlePolls + 1, 8);
      if(data.input_notice)notice(data.input_notice);
      cursor = data.cursor;
      if (data.truncated) notice('输出过快，部分早期内容已丢弃。可按 Ctrl+C 停止持续输出。');
      if (data.closed) { stopLocal('会话已结束'); return; }
    } catch (error) {
      if (generation !== version) return;
      stopLocal('连接已停止');
      notice(error.message);
      // An input request may already have reached the device: never retry it.
      api('/api/terminal/close', {id}, true).catch(() => {});
    } finally {
      exchanging = false;
      const idleDelay = idlePolls >= 4 ? 1000 : idlePolls >= 2 ? 500 : 250;
      schedule(queuedInput ? 20 : document.hidden ? 10000 : idleDelay);
    }
  }

  function sendInput(data) {
    if (!session) return;
    if (encoder.encode(queuedInput + data).length > 4096) {
      notice('单次输入超过 4 KiB，请分段粘贴后重试');
      return;
    }
    queuedInput += data;
    idlePolls = 0;
    schedule(20);
  }

  function fitTerminal() {
    if (!terminal) return;
    const container = element('terminal');
    const style = getComputedStyle(container);
    const width = container.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) - 15;
    const height = container.clientHeight - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
    const characterWidth = element('terminal-measure').getBoundingClientRect().width / 10;
    const cols = Math.max(20, Math.min(240, Math.floor(width / characterWidth)));
    const rows = Math.max(10, Math.min(70, Math.floor(height / 18.2)));
    if (cols !== terminal.cols || rows !== terminal.rows) {
      terminal.resize(cols, rows);
      resizePending = true;
      schedule(30);
    }
  }

  async function openSession(proof) {
    if (opening || session || !configured) return;
    if (!password.value) { password.focus(); return; }
    opening = true;
    const version = generation;
    let openedId = null;
    notice('');
    setState('正在验证并连接…', false);
    const secret = password.value;
    password.value = '';
    try {
      const data = await api('/api/terminal/open', {password:secret,captcha:proof || null,cols:terminal.cols,rows:terminal.rows});
      if (typeof data.id !== 'string' || !data.id || data.id.length > 128 || !Number.isSafeInteger(data.cursor) || data.cursor < 0) throw new Error('会话响应无效，请刷新页面');
      openedId = data.id;
      if (generation !== version || leaving) {
        api('/api/terminal/close', {id:openedId}, true).catch(() => {});
        return;
      }
      session = data.id;
      cursor = data.cursor;
      const activeGeneration = ++generation;
      terminal.reset();
      await writeOutput(data.output);
      if (generation !== activeGeneration || session !== data.id || leaving) return;
      if (data.closed) { stopLocal('会话已结束'); return; }
      setState('已连接', true);
      terminal.focus();
      resizePending = true;
      schedule(0);
    } catch (error) {
      stopLocal('未连接');
      if (openedId) api('/api/terminal/close', {id:openedId}, true).catch(() => {});
      notice(error.message);
    } finally {
      opening = false;
      setState(session ? '已连接' : '未连接', !!session);
      if (captcha) captcha.reset();
    }
  }

  function prepareCaptcha(config) {
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('验证服务连接超时，请刷新页面后重试')), 20000);
      const script = document.createElement('script');
      script.src = 'https://static.geetest.com/v4/gt4.js';
      script.referrerPolicy = 'no-referrer';
      script.onerror = () => { clearTimeout(timeout); reject(new Error('验证服务加载失败，请刷新页面后重试')); };
      script.onload = () => {
        if (typeof window.initGeetest4 !== 'function') { clearTimeout(timeout); reject(new Error('验证服务无法初始化')); return; }
        window.initGeetest4({captchaId:config.captcha_id,product:'bind',language:'zho',protocol:'https://'}, object => {
          object.onReady(() => { clearTimeout(timeout); captcha = object; resolve(); })
            .onSuccess(() => openSession(object.getValidate()))
            .onError(() => { notice('验证服务异常，请刷新后重试'); });
        });
      };
      document.head.appendChild(script);
    });
  }

  form.addEventListener('submit', event => {
    event.preventDefault();
    if (opening || session) return;
    leaving = false;
    if (captchaRequired) {
      if (captcha) captcha.showCaptcha();
      else notice('验证服务尚未就绪，请稍后重试');
    } else openSession(null);
  });
  disconnectButton.addEventListener('click', () => { closeSession(false); notice(''); });
  element('clear-button').addEventListener('click', () => { if (terminal) { terminal.clear(); terminal.focus(); } });
  keyButtons.forEach(button => button.addEventListener('click', () => { sendInput(keys[button.dataset.key]); terminal.focus(); }));
  window.addEventListener('message', event => {
    if (event.origin !== window.location.origin || event.source !== window.parent) return;
    if (event.data && event.data.type === 'meridian-terminal-close') {
      leaving = true;
      closeSession(true);
      password.value = '';
    }
  });
  window.addEventListener('pagehide', () => { leaving = true; closeSession(true); password.value = ''; });
  window.addEventListener('pageshow', event => { leaving = false; if (event.persisted) notice('离开页面时会话已关闭，请重新连接'); });
  document.addEventListener('visibilitychange', () => schedule(document.hidden ? 10000 : 0));

  (async () => {
    try {
      if (typeof window.Terminal !== 'function') throw new Error('终端组件加载失败，请刷新页面');
      terminal = new window.Terminal({fontFamily:'ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace',fontSize:14,lineHeight:1.3,scrollback:2000,cursorBlink:true,disableStdin:true,allowProposedApi:false,convertEol:false,theme:{background:'#0b1220',foreground:'#e2e8f0',cursor:'#38bdf8',selectionBackground:'#38bdf844'},linkHandler:{activate:()=>{},hover:()=>{},leave:()=>{}},windowOptions:{}});
      terminal.open(element('terminal'));
      terminal.onData(sendInput);
      // Clipboard and hyperlink OSC operations are deliberately not exposed.
      terminal.parser.registerOscHandler(52, () => true);
      terminal.parser.registerOscHandler(8, () => true);
      const observer = new ResizeObserver(fitTerminal);
      observer.observe(element('terminal'));
      fitTerminal();
      const [config, auth] = await Promise.all([api('/api/terminal/config'), api('/api/auth/config')]);
      if (!config.available) throw new Error(config.error || '设备 SSH 终端尚未就绪');
      if (typeof config.csrf !== 'string' || !/^[a-f0-9]{64}$/i.test(config.csrf)) throw new Error('安全令牌无效，请重新登录');
      csrf = config.csrf;
      captchaRequired = !!auth.captcha_enabled;
      if (captchaRequired) { connectButton.textContent = '验证并连接'; setState('正在加载验证…', false); await prepareCaptcha(auth); }
      configured = true;
      setState('未连接', false);
      password.focus();
    } catch (error) { notice(error.message); setState('暂时不可用', false); }
  })();
})();
