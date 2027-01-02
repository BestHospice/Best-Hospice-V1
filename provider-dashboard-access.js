'use strict';

const normalize = value => typeof value === 'string' ? value.trim().toLowerCase() : '';
// These patterns flag role mailboxes. Passing this check does not establish
// ownership. An individual still needs to be confirmed by the administrator.
function roleInbox(value) {
  const local=normalize(value).split('@')[0].split('+')[0];
  return /^(info|intake|customer[._-]?service|referrals?|admissions?|front[._-]?desk)([._-]|$)/.test(local);
}
const personalLoginMessage='Use an individual work email for dashboard access. Contact providers@besthospice.com to set up your office. Referral notifications are unchanged.';
function validEmail(email) {
  const [local, domain, extra] = email.split('@');
  return email.length <= 254 && local.length <= 64 && extra === undefined && domain
    && /^[a-z0-9_%+'-]+(?:\.[a-z0-9_%+'-]+)*$/.test(local)
    && domain.includes('.') && domain.split('.').every(label =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

// Render runs prisma generate without migrate deploy. Use the exact same
// static DDL at startup and in the migration. No user input enters this SQL.
async function ensureDashboardGrants(prisma) {
  const file = require('path').join(__dirname, 'prisma/migrations/20261231005000_provider_dashboard_grants/migration.sql');
  await prisma.$executeRawUnsafe(require('fs').readFileSync(file, 'utf8'));
  const team = require('path').join(__dirname, 'prisma/migrations/20270101150000_provider_team/migration.sql');
  const sql = require('fs').readFileSync(team, 'utf8').split(';').map(s => s.trim()).filter(Boolean);
  await prisma.$transaction(sql.map(statement => prisma.$executeRawUnsafe(statement)));
}

function registerDashboardAccess(app, prisma, getAdminSession) {
  const path = '/api/admin/providers/:id/dashboard-users';
  const handle = action => async (req, res) => {
    res.set('Cache-Control', 'private, no-store');
    if (!getAdminSession(req)) return res.status(401).json({ error: 'Sign in to the admin dashboard.' });
    if (action !== 'list' && (req.get('X-Dashboard-Access') !== 'manage' ||
        (req.get('Sec-Fetch-Site') && req.get('Sec-Fetch-Site') !== 'same-origin'))) {
      return res.status(403).json({ error: 'Make changes from the admin dashboard.' });
    }
    const providerId = req.params.id;
    const conflict = error => ({ code: 409, error });
    try {
      const result = await prisma.$transaction(async tx => {
        const provider = await tx.provider.findUnique({ where: { id: providerId },
          select: { internalRole: true, providerLoginEmail: true } });
        if (!provider || provider.internalRole !== null) return { code: 404, error: 'Location unavailable.' };
        const primary = normalize(provider.providerLoginEmail);
        const grants = tx.providerDashboardGrant;
        const links = await tx.providerUserProvider.findMany({ where: { providerId },
          select: { providerUserId: true, providerUser: { select: { email: true } } } });
        const linked = new Map(links.map(l => [normalize(l.providerUser.email), l.providerUserId]));
        if (action === 'add') {
          const email = normalize(req.body?.email);
          if (!validEmail(email)) return { code: 400, error: 'Enter one valid work email.' };
          if (roleInbox(email)) return {code:400,error:personalLoginMessage};
          if (roleInbox(primary)) return conflict('Verify a new primary user first.');
          if (email === primary || linked.has(email)) return conflict('That email already has access.');
          await grants.create({ data: { providerId, email } });
        }
        if (action === 'remove') {
          const grant = await grants.findUnique({ where: { id: req.params.grantId } });
          if (!grant || grant.providerId !== providerId) return conflict('Access changed. Refresh this page.');
          if (primary === grant.email) return conflict('This is now the primary login. Review it before removing access.');
          await grants.delete({ where: { id: grant.id } });
          // A link may have appeared after the initial list was read. Serializable
          // isolation makes a conflicting enrollment or removal roll back.
          const user = await tx.providerUser.findUnique({ where: { email: grant.email }, select: { id: true } });
          if (user) {
            await tx.providerUserProvider.deleteMany({ where: { providerUserId: user.id, providerId } });
            await tx.providerUser.updateMany({ where: { id: user.id, activeProviderId: providerId },
              data: { activeProviderId: null } });
          }
        }
        const rows = await grants.findMany({ where: { providerId }, orderBy: { createdAt: 'asc' } });
        const verified = await tx.providerUser.findMany({
          where: { email: { in: rows.map(r => r.email) }, emailVerifiedAt: { not: null } }, select: { email: true }
        });
        const hasAccount = new Set(verified.map(u => u.email));
        return { primary, users: rows.map(({ id, email, staffPermissions }) => ({
          id, email, limited: staffPermissions != null, active: linked.has(email), existing: hasAccount.has(email)
        })) };
      }, { isolationLevel: 'Serializable' });
      if (result.error) return res.status(result.code).json({ error: result.error });
      res.json(result);
    } catch (e) {
      if (['P2002', 'P2034', 'P2025'].includes(e.code)) {
        return res.status(409).json({ error: 'This email is already authorized or access changed. Refresh to check.' });
      }
      res.status(503).json({ error: 'Could not confirm dashboard access. Refresh to check before trying again.' });
    }
  };
  app.get(path, handle('list'));
  app.post(path, handle('add'));
  app.delete(path + '/:grantId', handle('remove'));
}
module.exports = { registerDashboardAccess, ensureDashboardGrants, validEmail, roleInbox, personalLoginMessage };
