(() => {
  const btnStyles = `
    position:fixed; right:18px; bottom:18px; z-index:9999;
    background:linear-gradient(135deg,var(--accent),var(--accent-2)); color:#fff;
    border:none; border-radius:999px; padding:10px 14px; font-weight:700;
    box-shadow:0 12px 28px rgba(15,118,110,0.28); cursor:pointer;
  `;
    const panelStyles = `
    position:fixed; right:18px; bottom:70px; z-index:9999; width:320px;
    background:#fff; border:1px solid #e5e7eb; border-radius:14px;
    box-shadow:0 18px 38px rgba(15,23,42,0.25); display:flex; flex-direction:column; overflow:hidden;
  `;
  const headerStyles = `
    padding:10px 12px; background:#0f172a; color:#fff; font-weight:800; display:flex; justify-content:space-between; align-items:center;
  `;
  const bodyStyles = `padding:10px; display:flex; flex-direction:column; gap:8px; max-height:340px; overflow:auto;`;
  const inputStyles = `width:100%; padding:10px; border:1px solid #d1d5db; border-radius:10px;`;

  const bubble = (text, from) => {
    const div = document.createElement('div');
    div.style.cssText = `padding:10px; border-radius:10px; max-width:90%; font-size:14px; line-height:1.4; ${from === 'agent' ? 'background:#eef2ff; color:#1f2937;' : 'background:#f8fafc; color:#111827; align-self:flex-end;'} `;
    div.textContent = String(text || '');
    return div;
  };

  function addMainMenuButton() {
    try {
      if (document.getElementById('main-menu-btn')) return;
      const btn = document.createElement('a');
      btn.id = 'main-menu-btn';
      btn.href = '/';
      btn.textContent = 'Main Menu';
      btn.style.cssText = `
        position:fixed; right:170px; bottom:18px; z-index:9998;
        background:linear-gradient(135deg,var(--accent),var(--accent-2)); color:#fff; padding:10px 14px;
        border-radius:999px; font-weight:700; text-decoration:none;
        box-shadow:0 12px 28px rgba(15,118,110,0.22);
      `;
      document.body.appendChild(btn);
    } catch (e) {
      /* ignore */
    }
  }

  function getMode() {
    const token = localStorage.getItem('provider_jwt');
    return token ? 'provider' : 'client';
  }

  // Friendly labels for known paths — used when the server returns no label (old fallback)
  const NAV_LABELS = {
    '/index.html': 'Find providers near you',
    '/': 'Find providers near you',
    '/provider-dashboard.html': 'Provider login',
    '/provider-dashboard-home.html': 'Your dashboard',
    '/education.html': 'Learn about care options',
    '/contact.html': 'Contact us',
    '/why.html': 'About Best Hospice',
    '/locations.html': 'View all locations',
    '/faq-blog.html': 'FAQ & Blog',
    '/states/arizona.html': 'Hospice providers in Arizona',
    '/states/texas.html': 'Hospice providers in Texas',
    '/states/california.html': 'Hospice providers in California',
    '/states/georgia.html': 'Hospice providers in Georgia',
    '/states/alabama.html': 'Hospice providers in Alabama',
    '/states/colorado.html': 'Hospice providers in Colorado',
    '/states/maryland.html': 'Hospice providers in Maryland',
    '/states/new-jersey.html': 'Hospice providers in New Jersey',
    '/states/pennsylvania.html': 'Hospice providers in Pennsylvania',
    '/states/south-carolina.html': 'Hospice providers in South Carolina',
    '/states/tennessee.html': 'Hospice providers in Tennessee',
    '/states/utah.html': 'Hospice providers in Utah',
    '/states/virginia.html': 'Hospice providers in Virginia',
    '/states/west-virginia.html': 'Hospice providers in West Virginia',
  };

  const conversationHistory = [];

  async function chat(message, mode, token) {
    const payload = { message, mode, history: conversationHistory.slice(-14), turnstileToken: null };
    const headers = { 'Content-Type': 'application/json' };
    if (mode === 'provider' && token) headers['Authorization'] = 'Bearer ' + token;
    const res = await fetch('/api/ai/chat', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'Something went wrong. Please try again.');
    conversationHistory.push({ role: 'user', content: message });
    if (data.reply) conversationHistory.push({ role: 'assistant', content: data.reply });
    return data;
  }

  function init() {
    addMainMenuButton();
    if (document.getElementById('abel-chat-btn')) return;
    const btn = document.createElement('button');
    btn.id = 'abel-chat-btn';
    btn.style.cssText = btnStyles;
    btn.textContent = 'Abel • Need help?';

    const panel = document.createElement('div');
    panel.id = 'abel-chat-panel';
    panel.style.cssText = panelStyles;
    panel.style.display = 'none';

    const header = document.createElement('div');
    header.style.cssText = headerStyles;
    header.innerHTML = `
      <span>Abel (AI)</span>
      <div style="display:flex; gap:6px; align-items:center;">
        <button id="abel-send-top" style="background:linear-gradient(135deg,var(--accent),var(--accent-2)); color:#fff; border:none; padding:6px 10px; border-radius:8px; font-weight:700; cursor:pointer;">Send</button>
        <button id="abel-close" style="background:transparent; color:#fff; border:none; font-size:16px; cursor:pointer;">×</button>
      </div>
    `;

    const body = document.createElement('div');
    body.id = 'abel-body';
    body.style.cssText = bodyStyles;
    body.appendChild(bubble('Hi, I am Abel. Are you a Client/Family member or a Provider? I can help with questions and site navigation.', 'agent'));

    const inputRow = document.createElement('div');
    inputRow.style.cssText = 'display:flex; gap:8px; align-items:flex-end;';
    const input = document.createElement('textarea');
    input.id = 'abel-input';
    input.rows = 2;
    input.style.cssText = `${inputStyles} flex:1;`;
    input.placeholder = 'Type your message...';
    inputRow.appendChild(input);

    const wrapper = document.createElement('div');
    wrapper.style.cssText = 'display:flex; flex-direction:column; gap:8px; padding:10px;';
    wrapper.appendChild(body);
    wrapper.appendChild(inputRow);

    panel.appendChild(header);
    panel.appendChild(wrapper);

    document.body.appendChild(btn);
    document.body.appendChild(panel);

    // Never float help or navigation over callback controls on narrow screens.
    const slot = document.querySelector('[data-care-tools]');
    if (slot) {
      const menu = document.getElementById('main-menu-btn');
      slot.style.cssText = 'display:flex;flex-wrap:wrap;justify-content:center;gap:10px;margin:12px auto';
      for (const control of [menu, btn]) {
        if (!control) continue;
        control.style.cssText = 'display:inline-flex;align-items:center;justify-content:center;background:white;color:#235e50;border:1px solid #b1c6bc;border-radius:28px;padding:10px 14px;font:600 14px sans-serif;cursor:pointer;min-height:44px';
        slot.appendChild(control);
      }
      panel.style.maxWidth = 'calc(100vw - 36px)';
    }

    btn.addEventListener('click', () => {
      panel.style.display = panel.style.display === 'none' ? 'flex' : 'none';
    });
    header.querySelector('#abel-close').addEventListener('click', () => panel.style.display = 'none');

    const SESSION_MSG_LIMIT = 15;
    const SESSION_KEY = 'abel_msg_count';

    const sendAction = async () => {
      const msg = input.value.trim();
      if (!msg) return;
      const token = localStorage.getItem('provider_jwt');
      const onProviderPage = window.location.pathname.includes('provider-dashboard');
      if (onProviderPage && !token) {
        body.appendChild(bubble('Please log in on the Provider Dashboard to continue this chat as a provider.', 'agent'));
        body.scrollTop = body.scrollHeight;
        return;
      }

      // Session message limit for non-authenticated users
      if (!token) {
        const msgCount = parseInt(sessionStorage.getItem(SESSION_KEY) || '0', 10);
        if (msgCount >= SESSION_MSG_LIMIT) {
          body.appendChild(bubble("You've reached the message limit for this session. Please start a new browser session or contact us directly for more help.", 'agent'));
          body.scrollTop = body.scrollHeight;
          return;
        }
        sessionStorage.setItem(SESSION_KEY, msgCount + 1);
      }
      const mode = token ? 'provider' : 'client';
      body.appendChild(bubble(msg, 'user'));
      input.value = '';
      body.scrollTop = body.scrollHeight;
      try {
        const resp = await chat(msg, mode, token);
        if (resp.reply) body.appendChild(bubble(resp.reply, 'agent'));
        if (resp.navigateTo) {
          const label = resp.navigateLabel || NAV_LABELS[resp.navigateTo] || null;
          if (label) {
            const nav = document.createElement('div');
            nav.style.cssText = 'margin-top:6px;';
            const linkBtn = document.createElement('button');
            linkBtn.style.cssText = `${btnStyles} padding:8px 10px; box-shadow:none; font-size:13px;`;
            linkBtn.textContent = label;
            linkBtn.addEventListener('click', () => { window.location.href = resp.navigateTo; });
            nav.appendChild(linkBtn);
            body.appendChild(nav);
          }
        }
      } catch (err) {
        body.appendChild(bubble(err.message, 'agent'));
      }
      body.scrollTop = body.scrollHeight;
    };

    header.querySelector('#abel-send-top').addEventListener('click', sendAction);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendAction();
      }
    });
  }

  function scheduleInit() {
    if ('requestIdleCallback' in window) {
      requestIdleCallback(init, { timeout: 2000 });
    } else {
      setTimeout(init, 200);
    }
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', scheduleInit);
  } else {
    scheduleInit();
  }
})();
