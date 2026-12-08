// Isolated admin diagnostic. Never writes leads, conversions or provider counters.
const TEST_INBOX = 'crawfordoutland12@gmail.com';
function registerInternalNotificationTest(app, { authorized, prisma, geocode, send, audit }) {
  let busy = false;
  let lastAcceptedAt = 0;
  const candidates = () => prisma.provider.findMany({
    where: { state: 'HI', internalRole: { not: null } },
    select: { id: true, name: true, zip: true, city: true, internalRole: true }
  });
  app.get('/api/admin/hawaii-test', async (req, res) => {
    if (!authorized(req)) return res.status(401).json({ error: 'Unauthorized' });
    try { res.json({ providers: await candidates(), recipient: TEST_INBOX }); }
    catch (_) { res.status(500).json({ error: 'Could not load the internal Hawaii location.' }); }
  });
  app.post('/api/admin/hawaii-test', async (req, res) => {
    if (!authorized(req)) return res.status(401).json({ error: 'Unauthorized' });
    if (req.get('X-BH-Admin-Test') !== '1') return res.status(400).json({ error: 'Use the admin test panel.' });
    if (busy || Date.now() - lastAcceptedAt < 60000) return res.status(429).json({ error: 'Wait one minute before another test.' });
    busy = true;
    try {
      const rows = await candidates();
      const provider = rows.find(p => p.id === req.body?.providerId);
      if (!provider) return res.status(400).json({ error: 'Select an internal Hawaii location.' });
      const geo = await geocode(provider.zip);
      if (!geo) return res.status(502).json({ error: 'ZIP lookup failed. No test email was sent.' });
      const safe = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
      await send(TEST_INBOX, `TEST ONLY: Hawaii notification for ZIP ${provider.zip}`,
        `<h2>Best Hospice internal notification test</h2><p>This is a test, not a patient referral. No real providers were contacted.</p><p>Location: ${safe(provider.name)}<br>Saved ZIP: ${safe(provider.zip)}<br>ZIP lookup: ${safe(geo.label)}</p><p>The ZIP lookup and email submission completed. Receiving this email confirms inbox delivery. No lead or conversion was created.</p>`);
      lastAcceptedAt = Date.now();
      await audit(provider.id, { zip: provider.zip, recipient: TEST_INBOX, status: 'accepted_by_email_service' });
      res.json({ status: 'accepted_by_email_service', zip: provider.zip, recipient: TEST_INBOX,
        message: 'ZIP lookup passed. The email service accepted the test. Check your inbox or spam folder to confirm delivery. No real providers were contacted.' });
    } catch (_) { res.status(502).json({ error: 'Test submission could not be confirmed. Check your inbox before retrying; no real providers were targeted.' }); }
    finally { busy = false; }
  });
}
module.exports = { registerInternalNotificationTest };
