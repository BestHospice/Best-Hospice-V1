window.adminAuth = (() => {
  async function getSession() {
    const res = await fetch('/api/admin/session', { credentials: 'same-origin' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'Unauthorized');
    return data;
  }

  async function post(path,body) {
    const r=await fetch(path,{method:'POST', credentials:'same-origin',cache:'no-store',
      headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const data=await r.json().catch(()=>({}));
    if (!r.ok) throw Object.assign(new Error(data.error||'Sign-in failed.'),{http:r.status,status:data.status});
    return data;
  }
  const login=(email,password,rememberDevice=false)=>post('/api/admin/login',{email,password,rememberDevice});
  const verify=body=>post('/api/admin/mfa',body);

  async function logout() {
    const response=await fetch('/api/admin/logout', {
      method: 'POST',
      credentials: 'same-origin'
    });
    if (!response.ok) throw Error('Sign out failed');
  }

  async function requireSession() {
    try {
      return await getSession();
    } catch (_err) {
      const next = encodeURIComponent(window.location.pathname + window.location.search);
      window.location.href = `/admin.html?next=${next}`;
      throw _err;
    }
  }

  return { getSession, login, verify, logout, requireSession };
})();
