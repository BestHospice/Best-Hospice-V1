'use strict';

const PROVIDER_MONTHLY_RATE = 150;
const PARTNER = Object.freeze({
  product: 'prod_TmVaTiqsfEh4TJ',
  lookupKey: 'besthospice_partner_usd_monthly_' + PROVIDER_MONTHLY_RATE,
  cents: PROVIDER_MONTHLY_RATE * 100
});

function checkoutBlock(provider, isInternalProvider) {
  if (isInternalProvider(provider)) return 'Internal accounts cannot start a subscription.';
  const status = String(provider.subscriptionStatus || '').trim().toLowerCase();
  if (!['canceled', 'incomplete_expired'].includes(status) && (status || provider.stripeSubscriptionId)) {
    return 'This location already has a subscription or pending payment. Check billing in your dashboard.';
  }
  return null;
}

function isPartnerPrice(price, sandboxPriceId = null) {
  const sandbox = Boolean(sandboxPriceId);
  if (!price || price.livemode !== !sandbox) return false;
  if (!price.id || (sandbox ? price.id !== sandboxPriceId :
    (price.lookup_key !== PARTNER.lookupKey || price.product !== PARTNER.product))) return false;
  return price.active === true && price.currency === 'usd' && price.unit_amount === PARTNER.cents
    && (price.unit_amount_decimal == null || Number(price.unit_amount_decimal) === PARTNER.cents)
    && price.billing_scheme === 'per_unit' && !price.transform_quantity && !price.custom_unit_amount
    && price.recurring?.interval === 'month' && price.recurring.interval_count === 1
    && price.recurring.usage_type === 'licensed' && !price.recurring.trial_period_days;
}

// A new amount needs its own Stripe Price. Never change a legacy subscription,
// transfer a lookup key, or use the product's default price as a fallback.
async function livePartnerPrice(stripe) {
  const query = { lookup_keys: [PARTNER.lookupKey], limit: 2 };
  const active = await stripe.prices.list({ ...query, active: true });
  if (active.has_more || active.data.length > 1) return null;
  if (active.data.length) return active.data[0];
  const archived = await stripe.prices.list({ ...query, active: false });
  if (archived.has_more || archived.data.length) return null;
  const product = await stripe.products.retrieve(PARTNER.product);
  if (product.id !== PARTNER.product || !product.livemode || !product.active) return null;
  // Concurrent first checkouts use one stable key across providers and servers.
  return stripe.prices.create({
    product: PARTNER.product, lookup_key: PARTNER.lookupKey,
    nickname: 'Partner analytics per location', currency: 'usd', unit_amount: PARTNER.cents,
    billing_scheme: 'per_unit', recurring: { interval: 'month', interval_count: 1, usage_type: 'licensed' }
  }, { idempotencyKey: 'create:' + PARTNER.lookupKey });
}

function createCheckoutHandler({ prisma, stripe, isInternalProvider, mayManage, env = process.env }) {
  return async function partnerCheckout(req, res) {
    res.set('Cache-Control', 'no-store');
    const { providerId = req.params.id, plan, email } = req.body || {};
    if (!req.providerUserId) return res.status(401).json({ error: 'Please sign in again.' });
    if (typeof providerId !== 'string' || !providerId.trim() || (req.params.id && req.params.id !== providerId)) {
      return res.status(400).json({ error: 'Select one location to continue.' });
    }
    if (!['verified', 'partner'].includes(plan)) {
      return res.status(400).json({ error: 'Choose the current Partner plan at $' + PROVIDER_MONTHLY_RATE + ' per month per location.' });
    }
    try {
      // Even the legacy email URL requires a linked ID. An email cannot identify a location.
      const link = await prisma.providerUserProvider.findUnique({
        where: { providerUserId_providerId: { providerUserId: req.providerUserId, providerId } },
        include: { provider: true }
      });
      const provider = link?.provider;
      if (!provider || (mayManage && !await mayManage(req.providerUserId,providerId)) || (email !== undefined && (typeof email !== 'string' ||
          email.trim().toLowerCase() !== provider.email?.trim().toLowerCase()))) {
        return res.status(403).json({ error: 'Check your account and selected location.' });
      }
      const blocked = checkoutBlock(provider, isInternalProvider);
      if (blocked) return res.status(isInternalProvider(provider) ? 403 : 409).json({ error: blocked });
      const unavailable = () => res.status(503).json({ error: 'Checkout is unavailable. Please contact provider support.' });
      if (!stripe || !env.STRIPE_SUCCESS_URL || !env.STRIPE_CANCEL_URL) return unavailable();

      const metadata = { providerId, plan: 'verified', planTier: 'verified' };
      const customer = provider.stripeCustomerId;
      if (customer) {
        const subscriptions = await stripe.subscriptions.list({ customer, status: 'all', limit: 100 });
        if (subscriptions.has_more || subscriptions.data.some(s => !['canceled', 'incomplete_expired'].includes(s.status))) {
          return res.status(409).json({ error: 'Please check existing subscriptions in your dashboard before continuing.' });
        }
      }
      const testing = /^(sk|rk)_test_/.test(env.STRIPE_SECRET_KEY || '');
      const fixture = testing && (env.STRIPE_PRICE_ID_PARTNER || env.STRIPE_PRICE_ID_VERIFIED ||
        env.STRIPE_PRICE_ID_GROWTH || env.STRIPE_PRICE_ID);
      if (testing && !fixture) return unavailable();
      const price = testing ? await stripe.prices.retrieve(fixture) : await livePartnerPrice(stripe);
      if (!isPartnerPrice(price, fixture)) return unavailable();
      const priceId = price.id;
      // New customers are created by Stripe at subscription checkout. Retrying
      // within this window returns the same session, including across tabs.
      const session = await stripe.checkout.sessions.create({
        mode: 'subscription',
        client_reference_id: providerId,
        ...(customer ? { customer } : { customer_email: provider.email || undefined }),
        line_items: [{ price: priceId, quantity: 1 }],
        success_url: env.STRIPE_SUCCESS_URL,
        cancel_url: env.STRIPE_CANCEL_URL,
        custom_text: { submit: { message: ('Partner analytics · $' + PROVIDER_MONTHLY_RATE +
          '/month for one location. Eligible locations can receive care request notifications for free. ' +
          provider.name + ' · ' + provider.address).slice(0, 300) } },
        metadata, subscription_data: { metadata }
      }, { idempotencyKey: ['partner', providerId, priceId, Math.floor(Date.now() / 1800000)].join(':') });
      if (!session?.url || new URL(session.url).protocol !== 'https:') return unavailable();
      return res.json({ ok: true, url: session.url });
    } catch (err) {
      console.error('Partner checkout failed', err?.type || 'checkout_error');
      return res.status(502).json({ error: 'Could not open Stripe. Check your billing status before retrying.' });
    }
  };
}

module.exports = { PROVIDER_MONTHLY_RATE, checkoutBlock, createCheckoutHandler, isPartnerPrice };
