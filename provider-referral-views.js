'use strict';
const fs = require('node:fs');
const path = require('node:path');

module.exports = function registerReferralViews(app, {
  prisma, requireProviderAuth, getProviderContext, ensureDischargeReferralTable,
  logAdminAction, hashIp, careLabels
}) {
  function register(route, action, view) {
    app.get('/api/provider/' + route, requireProviderAuth, async (req, res) => {
      res.set('Cache-Control', 'private, no-store');
      try {
        const ctx = await getProviderContext(req.providerUserId, route === 'patient-files' ? 'files' : 'discharge',
          req.headers?.['x-provider-location']);
        if (!ctx?.provider || ctx.providerId !== ctx.provider.id) {
          return res.status(403).json({ error: 'Verify a location first.' });
        }
        const result = await view(ctx.provider);
        await logAdminAction(req.providerUserId, action, ctx.providerId, {}, hashIp(req.ip || ''));
        res.json(result);
      } catch {
        res.status(500).json({ error: 'Unable to open this section.' });
      }
    });
  }

  register('patient-files', 'PATIENT_FILES_VIEW', async provider => {
    if (provider.state === 'HI' && provider.internalRole === 'cms_reference') {
      // Fail closed if a second reference office is ever configured.
      // Only the active, authorized location may receive the fictional sample.
      const matches = await prisma.provider.findMany({
        where: { state: 'HI', internalRole: 'cms_reference' },
        select: { id: true }, take: 2
      });
      if (matches.length !== 1 || matches[0].id !== provider.id) return { admissions: [] };
      return { demo: fs.readFileSync(path.join(__dirname, 'patient-files-demo.html'), 'utf8') };
    }
    // Admissions are self-reported. A callback contact is not necessarily
    // the patient. Do not create charts, infer admission dates or include notes.
    const admissions = await prisma.$queryRaw`
      SELECT o."lastStatusChangedAt" AS marked, MIN(n."createdAt") AS notified,
        l."firstName", l."lastName"
      FROM "LeadOutcome" o
      JOIN "LeadNotification" n ON n."providerId" = o."providerId" AND n."leadId" = o."leadId"
      JOIN "Lead" l ON l.id = o."leadId"
      WHERE o."providerId" = ${provider.id} AND o.status = 'admitted'
      GROUP BY o.id, l.id ORDER BY marked DESC, o.id`;
    return { admissions };
  });

  register('discharge-inbox', 'DISCHARGE_INBOX_VIEW', async provider => {
    if (provider.internalRole) return { referrals: [] };
    await ensureDischargeReferralTable();
    const rows = await prisma.$queryRaw`
      SELECT d.submitted_at, d.patient_first, d.patient_last, d.patient_zip,
             d.care_type, d.urgency, d.planner_name, d.planner_phone, d.planner_email
      FROM "DischargeOffice" o JOIN "DischargeReferral" d ON d.id = o."referralId"
      WHERE o."providerId" = ${provider.id} AND d.status = 'new'
      ORDER BY d.submitted_at DESC`;
    const labels = careLabels();
    return { referrals: rows.map(r => ({ ...r, care_type: labels[r.care_type] || 'Review with planner' })) };
  });
};
