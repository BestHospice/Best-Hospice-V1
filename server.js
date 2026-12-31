require('dotenv').config();
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { v4: uuid } = require('uuid');
const { PrismaClient } = require('@prisma/client');
const { sendProviderNotifications, sendLeadStatusNudgeEmail, sendTestEmail, sendGenericEmail, sendJobSeekerNotification, sendDischargeReferralNotifications, emailEnabled } = require('./email');
const { sendProviderSms, smsEnabled } = require('./sms');
const { careContactError, careScopeLabel, matchesCareScope } = require('./care-contact');
const arizonaCareGuides = require('./data/arizona-care-guides.json');
const Stripe = require('stripe');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Anthropic = require('@anthropic-ai/sdk');
const cron = require('node-cron');
const { runNewsletterPipeline, verifyUnsubscribeToken, loadSchedule: loadNewsletterSchedule, ensureNewsletterIssuesTable } = require('./newsletter-pipeline');
const { resolveProviderCmsContext } = require('./cms-provider-resolver');
const { buildProviderCmsMarket } = require('./cms-hospice-market');
const { buildPortfolio } = require('./provider-portfolio');
const { buildExecutiveReport } = require('./provider-executive-report');
const { buildProviderCmsQuality } = require('./cms-hospice-quality');
const { buildProviderCmsCompetitors } = require('./cms-hospice-competitors');
const { buildProviderCmsCompetitorDetail } = require('./cms-hospice-competitor-detail');
const { buildProviderRosterChanges } = require('./cms-hospice-roster-changes');
const { buildProviderFunnel, FUNNEL_WINDOWS, FUNNEL_STATUS } = require('./provider-funnel');
const {
  CONSUMER_LEAD_ELIGIBLE_WHERE,
  providerCoversLocation
} = require('./consumer-lead-eligibility');

const app = express();
const prisma = new PrismaClient();

// ─── INTERNAL PROVIDER ROLE ──────────────────────────────────────────────────
// Provider.internalRole marks a record kept for internal operational or
// reference purposes rather than as a real participating provider. NULL for
// every real provider. First value: "cms_reference".
//
// INVARIANT: a provider with a non-null internalRole is excluded from every
// public and business behaviour - client leads, job leads, the directory,
// location pages, the sitemap, its own public detail page, JSON-LD and billing -
// while KEEPING authenticated dashboard access. Exercising the real provider
// experience is the entire purpose of such an account.
//
// The three forms below must agree exactly, so all three key off NULL and
// nothing else. An empty string is therefore treated as INTERNAL, which is the
// fail-safe direction: a stray value excludes rather than exposes.
//
// ProviderExternalIdentity is unrelated and stays authoritative: it means "this
// provider IS that external provider". It must never be used to borrow another
// organisation's CMS data for testing - that is what this column is for.
const isInternalProvider = (provider) => provider != null && provider.internalRole != null;

// Prisma `where` fragment for public-only reads. A single key, deliberately not
// an OR, so it composes into an existing `where` without colliding with one.
const PUBLIC_PROVIDER_WHERE = { internalRole: null };

// Raw-SQL equivalents, for the hand-written queries that cannot use the Prisma
// fragment. Kept adjacent to it so all three cannot drift apart.
const PUBLIC_PROVIDER_SQL = '"internalRole" IS NULL';
const INTERNAL_PROVIDER_SQL = '"internalRole" IS NOT NULL';
const stripe = process.env.STRIPE_SECRET_KEY ? Stripe(process.env.STRIPE_SECRET_KEY) : null;
const anthropic = process.env.ANTHROPIC_API_KEY ? new Anthropic() : null;
app.set('trust proxy', true);

function getRequiredSecret(name) {
  const configured = String(process.env[name] || '').trim();
  if (configured) return configured;
  if (process.env.NODE_ENV === 'production') {
    throw new Error(`${name} must be configured in production`);
  }
  const ephemeral = crypto.randomBytes(32).toString('hex');
  console.warn(`${name} is not configured; using an ephemeral development-only value.`);
  return ephemeral;
}

const PORT = process.env.PORT || 8080;
const YOUTUBE_CHANNEL_ID = String(process.env.YOUTUBE_CHANNEL_ID || '').trim();
const ADMIN_TOKEN_ADD = getRequiredSecret('ADMIN_TOKEN_ADD');
const ADMIN_TOKEN_REMOVE = getRequiredSecret('ADMIN_TOKEN_REMOVE');
const ADMIN_TOKEN_DASH = getRequiredSecret('ADMIN_TOKEN_DASH');
const ADMIN_TOKEN_AUDIT = String(process.env.ADMIN_TOKEN_AUDIT || '').trim() || ADMIN_TOKEN_DASH;
// Admin credentials must come from the environment. These previously fell back
// to a default email and a bcrypt hash committed in this repo, so a missing env
// var silently re-enabled a password anyone with repo access could extract.
// A sentinel is used outside production rather than an empty string, so nothing
// can ever match by comparing blank to blank.
const ADMIN_CREDENTIAL_DISABLED = '__admin_credentials_not_configured__';
const requireAdminCredential = (name) => {
  const value = String(process.env[name] || '').trim();
  if (value) return value;
  if (process.env.NODE_ENV === 'production') {
    throw new Error(`${name} must be configured in production`);
  }
  console.warn(`${name} is not configured; admin email/password login is disabled in this environment.`);
  return ADMIN_CREDENTIAL_DISABLED;
};
const ADMIN_LOGIN_EMAIL = requireAdminCredential('ADMIN_LOGIN_EMAIL').toLowerCase();
const ADMIN_PASSWORD_HASH = requireAdminCredential('ADMIN_PASSWORD_HASH');
const ADMIN_CREDENTIALS_READY = ADMIN_LOGIN_EMAIL !== ADMIN_CREDENTIAL_DISABLED
  && ADMIN_PASSWORD_HASH !== ADMIN_CREDENTIAL_DISABLED;
const ADMIN_SESSION_COOKIE = 'bh_admin_session_v2';
// The eleven single-purpose admin pages were folded into admin-main.html as
// panels; only the console and the per-provider editor remain.
const ADMIN_PROTECTED_PAGES = new Set([
  '/admin-main.html',
  '/admin-provider-detail.html'
]);

// These eleven pages were removed once admin-main.html absorbed them as
// panels. Redirect rather than 404 so existing bookmarks keep working.
const REMOVED_ADMIN_PAGES = [
  '/admin-menu.html',
  '/admin-add.html',
  '/admin-manage.html',
  '/admin-dashboard.html',
  '/admin-audit.html',
  '/admin-newsletter.html',
  '/admin-territory.html',
  '/admin-hiring.html',
  '/admin-discharge-leads.html',
  '/admin-testimonials.html',
  '/admin-provider-notifications.html'
];
app.get(REMOVED_ADMIN_PAGES, (_req, res) => res.redirect(301, '/admin-main.html'));

function isAdminMainToken(token) {
  return token === ADMIN_TOKEN_DASH || token === ADMIN_TOKEN_AUDIT;
}
function parseCookies(req) {
  const raw = String(req.headers.cookie || '');
  return raw.split(';').reduce((acc, part) => {
    const idx = part.indexOf('=');
    if (idx <= 0) return acc;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (!key) return acc;
    try {
      acc[key] = decodeURIComponent(value);
    } catch (_err) {
      acc[key] = value;
    }
    return acc;
  }, {});
}
function getAdminSession(req) {
  const token = parseCookies(req)[ADMIN_SESSION_COOKIE];
  if (!token) return null;
  try {
    const payload = jwt.verify(token, ADMIN_SESSION_SECRET);
    if (payload?.type !== 'admin_session') return null;
    if (!ADMIN_CREDENTIALS_READY) return null;
    if (String(payload.email || '').trim().toLowerCase() !== ADMIN_LOGIN_EMAIL) return null;
    return payload;
  } catch (_err) {
    return null;
  }
}
function setAdminSessionCookie(res, token, maxAgeSeconds = 12 * 60 * 60) {
  const secure = process.env.NODE_ENV === 'production';
  const cookieParts = [
    `${ADMIN_SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`
  ];
  if (secure) cookieParts.push(`Domain=${process.env.COOKIE_DOMAIN || '.besthospice.com'}`);
  if (secure) cookieParts.push('Secure');
  res.setHeader('Set-Cookie', cookieParts.join('; '));
}
function clearAdminSessionCookie(res) {
  const secure = process.env.NODE_ENV === 'production';
  const cookieParts = [
    `${ADMIN_SESSION_COOKIE}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0'
  ];
  if (secure) cookieParts.push(`Domain=${process.env.COOKIE_DOMAIN || '.besthospice.com'}`);
  if (secure) cookieParts.push('Secure');
  res.setHeader('Set-Cookie', cookieParts.join('; '));
}
function hasAdminAccess(req, scopes = []) {
  if (getAdminSession(req)) return true;
  const token = String(req.headers['x-admin-token'] || '').trim();
  return scopes.some((scope) => {
    if (scope === 'add') return token === ADMIN_TOKEN_ADD;
    if (scope === 'remove') return token === ADMIN_TOKEN_REMOVE;
    if (scope === 'dash') return token === ADMIN_TOKEN_DASH;
    if (scope === 'audit') return token === ADMIN_TOKEN_AUDIT;
    if (scope === 'main') return isAdminMainToken(token);
    return false;
  });
}
const TURNSTILE_SECRET_KEY = process.env.TURNSTILE_SECRET_KEY || process.env.TURNSTILE_SECRET || '';
const TURNSTILE_BYPASS = process.env.TURNSTILE_BYPASS === 'true';
const TURNSTILE_SITE_KEY = process.env.TURNSTILE_SITE_KEY || '';
const RATE_LIMIT_PER_WINDOW = 5;
const RATE_LIMIT_WINDOW_MS = 2 * 60 * 60 * 1000; // 2 hours
const AUTH_RATE_LIMIT_PER_WINDOW = 10;
const AUTH_RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000; // 1 hour
const CHAT_RATE_LIMIT = 20; // max Abel messages per IP per hour
const CHAT_RATE_WINDOW_MS = 60 * 60 * 1000; // 1 hour
const ADMIN_LOGIN_FAILED_LIMIT = 5;
const ADMIN_LOGIN_FAILED_WINDOW_MS = 60 * 60 * 1000; // 1 hour
const AUTH_RATE_LIMIT_BYPASS_IPS = new Set(
  String(process.env.AUTH_RATE_LIMIT_BYPASS_IPS || '')
    .split(',')
    .map((ip) => ip.trim())
    .filter(Boolean)
);
const IP_SALT = process.env.IP_SALT || 'besthospice-salt';
const chatRateLimitMap = new Map(); // ipHash -> { count, windowStart }
function checkChatRateLimit(ipHash) {
  const now = Date.now();
  const entry = chatRateLimitMap.get(ipHash);
  if (!entry || now - entry.windowStart > CHAT_RATE_WINDOW_MS) {
    chatRateLimitMap.set(ipHash, { count: 1, windowStart: now });
    return true;
  }
  if (entry.count >= CHAT_RATE_LIMIT) return false;
  entry.count++;
  return true;
}
const EMAIL_ENABLED = emailEnabled();
const NEWSLETTER_FROM_EMAIL = process.env.NEWSLETTER_FROM_EMAIL || 'no-reply@besthospice.com';
const NEWSLETTER_UNSUBSCRIBE_SECRET = process.env.NEWSLETTER_UNSUBSCRIBE_SECRET || '';
const PROVIDER_JWT_SECRET = getRequiredSecret('PROVIDER_JWT_SECRET');
const ADMIN_SESSION_SECRET = getRequiredSecret('ADMIN_SESSION_SECRET');
const DASHBOARD_VERIFY_URL = process.env.DASHBOARD_VERIFY_URL || 'https://www.besthospice.com/provider-dashboard.html';
const PROVIDER_PLAN_DEFAULT = 'active';
// There is one subscription tier, Partner, at PROVIDER_MONTHLY_RATE. The stored
// string is still 'verified' because that is the key STRIPE_PRICE_ID_VERIFIED is
// filed under and what all existing rows contain; renaming it would mean a new
// Stripe env var plus a data migration for no functional gain. It is internal
// and never shown - every customer-facing surface says "Partner".
const SINGLE_PLAN_TIER = 'verified';
const normalizePlanTier = () => SINGLE_PLAN_TIER;
const normalizeCareType = (value) => {
  const type = String(value || '').trim().toLowerCase();
  if (type === 'hospice' || type === 'hospice-care') return 'hospice';
  if (type === 'palliative' || type === 'palliative-care') return 'palliative';
  if (type === 'home' || type === 'home-care') return 'home';
  return 'hospice';
};
// Provider.careType stores the short form ('hospice' | 'palliative' | 'home')
// while URLs and serviceConfig use the '-care' suffixed form. Anything that
// crosses between the two must go through these, or comparisons silently fail.
const SERVICE_KEY_BY_CARE_TYPE = {
  hospice: 'hospice-care',
  palliative: 'palliative-care',
  home: 'home-care'
};
const serviceKeyForCareType = (value) => SERVICE_KEY_BY_CARE_TYPE[normalizeCareType(value)] || 'hospice-care';

// Single source of truth for whether a location page (city or state) may be
// indexed. The renderers and both sitemap builders consult this, so a location
// URL can never be noindexed and submitted at the same time.
//
// Two levels, most specific wins:
//   1. a whole service, when every one of its location pages is worth indexing
//   2. individual places, promoted one at a time after that specific page has
//      received genuine local enrichment
//
// Level 2 exists so a state can be promoted on its own merits without making
// its 40 templated siblings indexable too. Add a place here only once its page
// carries real, sourced, local substance - not to increase coverage.
// The /<service> hub pages are a separate decision and remain indexable.
const INDEXABLE_LOCATION_SERVICES = new Set(['hospice-care']);
const INDEXABLE_LOCATION_EXCEPTIONS = new Set([
  // Enriched 2026-08-25 with Arizona licensure, ALTCS funding and
  // license-verification content. Baseline: reports/home-care-az-baseline.md
  'home-care/az'
]);
const serviceLocationIndexable = (serviceKey, placeSlug) => {
  const key = String(serviceKey || '');
  if (INDEXABLE_LOCATION_SERVICES.has(key)) return true;
  if (!placeSlug) return false;
  return INDEXABLE_LOCATION_EXCEPTIONS.has(`${key}/${String(placeSlug).toLowerCase()}`);
};

const normalizeZipCodeList = (value) => {
  const asString = Array.isArray(value) ? value.join(',') : String(value || '');
  const zips = asString
    .split(/[\s,;\n\r\t]+/)
    .map((z) => z.trim())
    .filter((z) => /^\d{5}$/.test(z));
  return Array.from(new Set(zips));
};
const zipCodesToStorage = (value) => {
  const zips = normalizeZipCodeList(value);
  return zips.length ? zips.join(',') : null;
};
const normalizeTusconText = (value) => String(value || '').replace(/\bTuscon\b/gi, 'Tucson');
const normalizeProviderCitySpelling = (provider) => {
  if (!provider || typeof provider !== 'object') return provider;
  return {
    ...provider,
    city: normalizeTusconText(provider.city),
    address: normalizeTusconText(provider.address)
  };
};

async function fixTusconProviderData() {
  try {
    await prisma.$executeRawUnsafe(`UPDATE "Provider" SET city='Tucson' WHERE city='Tuscon'`);
    await prisma.$executeRawUnsafe(`UPDATE "Provider" SET address=REPLACE(address,'Tuscon','Tucson') WHERE address LIKE '%Tuscon%'`);
  } catch (err) {
    console.error('Tuscon->Tucson data fix skipped', err?.message || err);
  }
}
const { PROVIDER_MONTHLY_RATE, checkoutBlock, createCheckoutHandler } = require('./provider-checkout');
// One tier, one rate. Enterprise multi-location subscriptions are priced in
// Stripe and are not represented here; see the note in the commit message.
// Assumed revenue to a provider per admitted client. Estimate only; used in Abel's ROI answers.
// Defaults for Abel's ROI math, matching the dashboard calculator's starting values.
const DEFAULT_REVENUE_PER_CLIENT_MONTH = 1000;
const DEFAULT_MONTHS_PER_CLIENT = 3;

// Use the actual Stripe amount for existing subscriptions and the current
// per-location offer for estimates when no subscription amount is available.
const providerRateById = async (providerId) => {
  if (!providerId) return PROVIDER_MONTHLY_RATE;
  try {
    await ensureProviderStripeColumns();
    const rows = await prisma.$queryRawUnsafe(
      `SELECT "subscriptionMonthlyCents" AS cents FROM "Provider" WHERE id = $1 LIMIT 1`,
      providerId
    );
    const cents = Number(rows?.[0]?.cents);
    if (Number.isFinite(cents) && cents > 0) return cents / 100;
    return PROVIDER_MONTHLY_RATE;
  } catch (err) {
    console.error('providerRateById failed, using default rate', err?.message || err);
    return PROVIDER_MONTHLY_RATE;
  }
};
// Admin-confirmed admissions for a provider - the same source the admin dashboard counts.
const providerAdmittedCount = async (providerId) => {
  if (!providerId) return 0;
  try {
    await ensureLeadAdminStatusColumns();
    const rows = await prisma.$queryRaw`
      SELECT COUNT(*)::int AS n FROM "Lead"
      WHERE "adminStatus" = 'admitted' AND "adminProviderId" = ${providerId}
    `;
    return Number(rows?.[0]?.n || 0);
  } catch (err) {
    console.error('providerAdmittedCount failed', err?.message || err);
    return 0;
  }
};
// With one tier there is no paid placement, so listing order is alphabetical
// and identical for every Partner. The old comparator sorted by plan rank and
// then by the `featured` flag, both of which tracked how much a provider paid.
const byName = (a, b) => String(a.name || '').localeCompare(String(b.name || ''));
const JOB_POLL_MS = 5000;
const JOB_LOCK_TIMEOUT_MS = 5 * 60 * 1000;
const JOB_MAX_ATTEMPTS = 3;
const JOB_RETRY_DELAY_MS = 5 * 60 * 1000;
const BLOG_VERIFICATION_WINDOW_MS = 24 * 60 * 60 * 1000;
const LEAD_STATUS_SIGNING_SECRET = process.env.LEAD_STATUS_SIGNING_SECRET || PROVIDER_JWT_SECRET;
const LEAD_STATUS_NUDGE_DELAY_MS = 7 * 24 * 60 * 60 * 1000;
const LEAD_STATUS_NUDGE_ENABLED = process.env.LEAD_STATUS_NUDGE_ENABLED === 'true';
// ─── QUALITY INTELLIGENCE RELEASE GATE ───────────────────────────────────────
// Quality Intelligence V1 ships DARK. The code can reach production before the
// CmsMeasureDefinition / CmsFacilityMeasure migration has been applied and the
// quality release has been ingested, and in that window the quality endpoint
// would correctly but MISLEADINGLY tell a real hospice that Medicare has not
// published its measures. This gate removes that provider-facing window: until
// it is switched on, the Quality panel looks exactly as it did before the
// feature existed.
//
// FAILS CLOSED. Only the exact string 'true' enables it, matching
// LEAD_STATUS_NUDGE_ENABLED above. Absent, 'false', 'TRUE', '1', 'on', 'yes' and
// anything else all leave it OFF, so a missing, misspelled or unexpected setting
// can only ever hide the module - never expose it early.
//
// Read once at boot rather than per request, so a single process cannot serve
// two different answers about whether the feature exists. Render restarts the
// service when an environment variable changes, which is the activation step.
const CMS_QUALITY_INTELLIGENCE_ENABLED = process.env.CMS_QUALITY_INTELLIGENCE_ENABLED === 'true';

// Competitor Intelligence V1 ships DARK, on the same terms and for the same
// reason as the Quality gate above. Competitors reads the CMS facility, service
// area and quality-measure tables; until the data behind it has been verified in
// production, a real hospice must not be shown a competitor landscape that might
// be empty, stale or partial. Until this is switched on the Competitors panel
// looks exactly as it did before the feature existed.
//
// FAILS CLOSED, with the identical comparison. Only the exact string 'true'
// enables it. Absent, 'false', 'TRUE', 'True', '1', 'on', 'yes' and anything else
// all leave it OFF, so a missing, misspelled or unexpected setting can only ever
// hide the module - never expose it early.
//
// Read once at boot rather than per request, so a single process cannot serve two
// different answers about whether the feature exists. Render restarts the service
// when an environment variable changes, which is the activation step.
//
// It gates the ENDPOINT and the CAPABILITY only. cms-hospice-competitors.js knows
// nothing about it, and neither My Market, Quality, consumer routing, Prisma nor
// any migration is touched by its value.
const CMS_COMPETITOR_INTELLIGENCE_ENABLED = process.env.CMS_COMPETITOR_INTELLIGENCE_ENABLED === 'true';
// ─── PROVIDER FUNNEL V1 RELEASE GATE ─────────────────────────────────────────
// Provider Funnel Intelligence V1 ships DARK, on the same terms as the two CMS
// gates above, but for a different reason. There is no ingestion to wait for -
// the data is our own - so what this gate buys is the chance to read the module
// the way a provider will read it before any provider can.
//
// 87.46% of recorded outcomes sit at the system default, and 30 of 37 providers
// have never recorded a single status update. Most providers will therefore see
// a module that says, correctly, that Best Hospice has no record of what
// happened to nearly all of their referrals. That is the truth and the module
// says so plainly, but it must be reviewed before it is shown, not after.
//
// FAILS CLOSED, with the identical comparison. Only the exact string 'true'
// enables it. Absent, 'false', 'TRUE', 'True', '1', 'on', 'yes' and anything
// else all leave it OFF, so a missing, misspelled or unexpected setting can only
// ever hide the module - never expose it early.
//
// Read once at boot rather than per request, so a single process cannot serve
// two different answers about whether the feature exists.
//
// It gates the ENDPOINT and the CAPABILITY only. provider-funnel.js knows
// nothing about it. The /api/provider/metrics reconciliation is deliberately
// NOT behind it: that fixed an overstatement which was wrong on its own terms,
// and it must not silently revert when this gate is off.
const PROVIDER_FUNNEL_V1_ENABLED = process.env.PROVIDER_FUNNEL_V1_ENABLED === 'true';

// ─── CMS ROSTER CHANGE INTELLIGENCE RELEASE GATE ─────────────────────────────
// "What's Changed" ships DARK, on exactly the same terms as the two CMS gates
// above and by the same exact-string comparison, so an unset variable, "TRUE",
// "1" or "yes" all leave it OFF. There is no code path that turns it on because
// data happens to exist.
//
// The reason to wait is specific to this module. Production holds ONE ingested
// cms_hospice observation release, so the only honest answer the engine can give
// today is insufficient_history. That is a correct product state and the module
// is built to show it, but a provider opening a "What's Changed" panel that can
// only ever say "nothing yet" learns nothing about whether the feature works -
// and we would learn nothing either. The gate buys the chance to read the first
// real release-over-release comparison ourselves, against the archived releases,
// before any provider reads one.
//
// It gates the ENDPOINT and the CAPABILITY only. cms-hospice-roster-changes.js
// knows nothing about it, and neither My Market, Quality, Competitors, the
// provider funnel, consumer routing, Prisma nor any migration is touched by its
// value.
const CMS_ROSTER_CHANGES_ENABLED = process.env.CMS_ROSTER_CHANGES_ENABLED === 'true';
// The window a provider sees when they have not chosen one. 90 days is wide
// enough that a typical provider has some referrals in it - 30 days holds 212
// pairs platform-wide against 781 for 90 - without reaching so far back that it
// describes a service the provider no longer recognises.
const PROVIDER_FUNNEL_DEFAULT_WINDOW = '90d';
const LEAD_OUTCOME_VALUES = ['new', 'contacted', 'qualified', 'admitted', 'not_a_fit', 'no_response'];
const LEAD_OUTCOME_LABELS = {
  new: 'Received',
  contacted: 'Contacted',
  qualified: 'Contacted',
  admitted: 'Admitted',
  not_a_fit: 'Not a True Lead',
  no_response: 'Not a True Lead'
};

let newsletterTableReady = false;
async function ensureNewsletterSubscribersTable() {
  if (newsletterTableReady) return;
  await prisma.$executeRawUnsafe(`
    CREATE TABLE IF NOT EXISTS newsletter_subscribers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      source TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await prisma.$executeRawUnsafe(`
    CREATE INDEX IF NOT EXISTS idx_newsletter_subscribers_email
    ON newsletter_subscribers(email)
  `);
  newsletterTableReady = true;
}

let websiteEventsTableReady = false;
async function ensureWebsiteEventsTable() {
  if (websiteEventsTableReady) return;
  await prisma.$executeRawUnsafe(`
    CREATE TABLE IF NOT EXISTS website_events (
      id TEXT PRIMARY KEY,
      viewer_id TEXT NOT NULL,
      session_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      path TEXT NOT NULL,
      referrer TEXT,
      duration_ms INTEGER,
      scroll_depth INTEGER,
      event_value TEXT,
      metadata_json TEXT,
      user_agent TEXT,
      ip_hash TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await prisma.$executeRawUnsafe(`CREATE INDEX IF NOT EXISTS idx_website_events_created_at ON website_events(created_at)`);
  await prisma.$executeRawUnsafe(`CREATE INDEX IF NOT EXISTS idx_website_events_event_type ON website_events(event_type)`);
  await prisma.$executeRawUnsafe(`CREATE INDEX IF NOT EXISTS idx_website_events_viewer_id ON website_events(viewer_id)`);
  await prisma.$executeRawUnsafe(`CREATE INDEX IF NOT EXISTS idx_website_events_session_id ON website_events(session_id)`);
  websiteEventsTableReady = true;
}

let waitlistTableReady = false;
async function ensureTestimonialsTable() {
  await prisma.$executeRawUnsafe(`
    CREATE TABLE IF NOT EXISTS "Testimonial" (
      id TEXT PRIMARY KEY,
      quote TEXT NOT NULL,
      author_name TEXT NOT NULL,
      author_title TEXT,
      active BOOLEAN NOT NULL DEFAULT true,
      display_order INT NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await prisma.$executeRawUnsafe(`ALTER TABLE "Testimonial" ADD COLUMN IF NOT EXISTS "status" TEXT NOT NULL DEFAULT 'approved'`);
  await prisma.$executeRawUnsafe(`ALTER TABLE "Testimonial" ADD COLUMN IF NOT EXISTS "provider_id" TEXT`);
  await prisma.$executeRawUnsafe(`ALTER TABLE "Testimonial" ADD COLUMN IF NOT EXISTS "reviewed_at" TIMESTAMPTZ`);
}

async function ensureWaitlistTable() {
  if (waitlistTableReady) return;
  await prisma.$executeRawUnsafe(`
    CREATE TABLE IF NOT EXISTS "WaitlistRequest" (
      "id" TEXT NOT NULL,
      "zip" TEXT NOT NULL,
      "contactEmail" TEXT,
      "contactPhone" TEXT,
      "timeline" TEXT,
      "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "firstChannel" TEXT,
      "lastChannel" TEXT,
      "firstLandingPage" TEXT,
      CONSTRAINT "WaitlistRequest_pkey" PRIMARY KEY ("id")
    )
  `);
  waitlistTableReady = true;
}

let dischargeReferralTableReady = false;
async function ensureDischargeReferralTable() {
  if (dischargeReferralTableReady) return;
  await prisma.$executeRawUnsafe(`
    CREATE TABLE IF NOT EXISTS "DischargeReferral" (
      "id" TEXT NOT NULL,
      "planner_name" TEXT,
      "planner_title" TEXT,
      "planner_email" TEXT,
      "planner_phone" TEXT,
      "facility" TEXT,
      "patient_first" TEXT,
      "patient_last" TEXT,
      "patient_zip" TEXT,
      "care_type" TEXT,
      "urgency" TEXT,
      "insurance" TEXT,
      "notes" TEXT,
      "status" TEXT NOT NULL DEFAULT 'new',
      "source" TEXT NOT NULL DEFAULT 'discharge_planner',
      "submitted_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "DischargeReferral_pkey" PRIMARY KEY ("id")
    )
  `);
  dischargeReferralTableReady = true;
}

let jobLeadTableReady = false;
async function ensureJobLeadTable() {
  if (jobLeadTableReady) return;
  await prisma.$executeRawUnsafe(`
    CREATE TABLE IF NOT EXISTS "JobLead" (
      "id" TEXT NOT NULL,
      "zip" TEXT NOT NULL,
      "name" TEXT,
      "email" TEXT,
      "phone" TEXT,
      "role" TEXT,
      "licensed" TEXT,
      "availability" TEXT,
      "timeline" TEXT,
      "experience" TEXT,
      "openToMultiple" TEXT,
      "notifiedProviderIds" TEXT,
      "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "JobLead_pkey" PRIMARY KEY ("id")
    )
  `);
  await prisma.$executeRawUnsafe(`
    ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "activelyHiring" BOOLEAN NOT NULL DEFAULT TRUE
  `);
  await prisma.$executeRawUnsafe(`
    ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "receiveClientLeads" BOOLEAN NOT NULL DEFAULT TRUE
  `);
  await prisma.$executeRawUnsafe(`
    ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "receiveJobLeads" BOOLEAN NOT NULL DEFAULT TRUE
  `);
  jobLeadTableReady = true;
}

// ─── CONSUMER LOCATION RESOLUTION ────────────────────────────────────────────
// One ZIP -> coordinates path for both the browser (/api/geocode) and the
// server-side eligibility checks, so display and routing cannot disagree about a
// provider sitting near a radius boundary.
//
// Cached in process because /api/notify now resolves a location on every consumer
// submission, and consumer ZIPs repeat heavily. Bounded so a stream of distinct
// ZIPs cannot grow it without limit. ZIP centroids do not move, so no TTL.
const ZIP_GEOCODE_CACHE = new Map();
const ZIP_GEOCODE_CACHE_MAX = 5000;

async function geocodeZipCentroid(zip) {
  const clean = String(zip == null ? '' : zip).trim();
  if (!/^\d{5}$/.test(clean)) return null;
  if (ZIP_GEOCODE_CACHE.has(clean)) return ZIP_GEOCODE_CACHE.get(clean);
  let result = null;
  try {
    const url = `https://nominatim.openstreetmap.org/search?format=json&postalcode=${encodeURIComponent(clean)}&countrycodes=us&limit=1&addressdetails=1`;
    const response = await fetch(url, {
      signal: AbortSignal.timeout(2500),
      headers: { 'Accept-Language': 'en', 'User-Agent': 'BestHospice/1.0 (contact@besthospice.com)' }
    });
    if (response.ok) {
      const data = await response.json();
      if (Array.isArray(data) && data.length) {
        const lat = parseFloat(data[0].lat);
        const lon = parseFloat(data[0].lon);
        if (Number.isFinite(lat) && Number.isFinite(lon)) {
          result = { lat, lon, label: data[0].display_name || '' };
        }
      }
    }
  } catch (err) {
    console.error('ZIP geocode failed', err && err.message);
  }
  if (!result) {
    try {
      const response = await fetch(`https://api.zippopotam.us/us/${clean}`, {
        signal: AbortSignal.timeout(2500)
      });
      if (response.ok) {
        const data = await response.json();
        const place = data.places?.[0];
        const lat = Number.parseFloat(place?.latitude);
        const lon = Number.parseFloat(place?.longitude);
        if (data['post code'] === clean && data['country abbreviation'] === 'US' &&
            Number.isFinite(lat) && Math.abs(lat) <= 90 &&
            Number.isFinite(lon) && Math.abs(lon) <= 180) {
          result = { lat, lon, label: `${place['place name']}, ${place.state}, ${clean}, United States` };
        }
      }
    } catch (err) {
      console.error('Fallback ZIP geocode failed', err && err.message);
    }
  }
  // Only successes are cached. A transient outage must not pin a null for the
  // lifetime of the process, because a null means "notify nobody by radius".
  if (result) {
    if (ZIP_GEOCODE_CACHE.size >= ZIP_GEOCODE_CACHE_MAX) {
      ZIP_GEOCODE_CACHE.delete(ZIP_GEOCODE_CACHE.keys().next().value);
    }
    ZIP_GEOCODE_CACHE.set(clean, result);
  }
  return result;
}

/**
 * The location a consumer lead is evaluated against. `lat`/`lon` are null when
 * geocoding failed, which providerCoversLocation() treats as "no radius match" -
 * so a geocode outage narrows the eligible set to providers with an explicit ZIP
 * list and never widens it.
 */
async function resolveConsumerLocation(zip) {
  const clean = String(zip == null ? '' : zip).trim();
  const geo = /^\d{5}$/.test(clean) ? await geocodeZipCentroid(clean) : null;
  return { zip: clean, lat: geo ? geo.lat : null, lon: geo ? geo.lon : null };
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const toRad = (v) => (v * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

let leadSessionColumnReady = false;
let leadAdminStatusColumnReady = false;
async function ensureLeadSessionColumn() {
  if (leadSessionColumnReady) return;
  await prisma.$executeRawUnsafe(`ALTER TABLE "Lead" ADD COLUMN IF NOT EXISTS "sessionId" TEXT`);
  await prisma.$executeRawUnsafe(`CREATE INDEX IF NOT EXISTS idx_lead_session_id ON "Lead"("sessionId")`);
  leadSessionColumnReady = true;
}

let providerStripeColumnsReady = false;
async function ensureProviderStripeColumns() {
  if (providerStripeColumnsReady) return;
  await prisma.$executeRawUnsafe(`ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "stripeCustomerId" TEXT`);
  await prisma.$executeRawUnsafe(`ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "stripeSubscriptionId" TEXT`);
  await prisma.$executeRawUnsafe(`ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "subscriptionStatus" TEXT`);
  await prisma.$executeRawUnsafe(`ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "currentPeriodEnd" TIMESTAMP`);
  // Internal accounting label only.
  await prisma.$executeRawUnsafe(`ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "billingMode" TEXT NOT NULL DEFAULT 'free'`);
  // What the provider is actually billed each month, in cents, read from the
  // Stripe subscription. Null until they have one, in which case ROI falls back
  // to PROVIDER_MONTHLY_RATE. This exists so Enterprise multi-location
  // subscribers are not quoted the single-location Partner price.
  await prisma.$executeRawUnsafe(`ALTER TABLE "Provider" ADD COLUMN IF NOT EXISTS "subscriptionMonthlyCents" INTEGER`);
  providerStripeColumnsReady = true;
}

// Optional admin bookkeeping only. The Stripe status is displayed separately.
const providerBillingState = (row) => {
  const mode = String(row?.billingMode || 'free').toLowerCase();
  if (mode === 'billed') return { state: 'billed', label: 'Billed' };
  if (mode === 'free') return { state: 'free', label: 'Free' };
  return { state: 'unassigned', label: 'Unassigned' };
};

// Newer Stripe API versions moved current_period_end onto the subscription items.
const subscriptionPeriodEnd = (subscription) => {
  if (!subscription) return null;
  if (Number.isFinite(subscription.current_period_end)) return subscription.current_period_end;
  const item = subscription.items?.data?.[0];
  return Number.isFinite(item?.current_period_end) ? item.current_period_end : null;
};

// The real monthly amount on a Stripe subscription, in cents, normalized to a
// month so a yearly plan is not reported as a month's cost. Reads the modern
// items[].price shape and falls back to the legacy top-level plan.
const subscriptionMonthlyCents = (subscription) => {
  if (!subscription) return null;
  const item = subscription.items?.data?.[0];
  const price = item?.price || subscription.plan;
  const unit = Number(price?.unit_amount ?? price?.amount);
  if (!Number.isFinite(unit)) return null;
  const qty = Number(item?.quantity) || 1;
  const interval = String(price?.recurring?.interval || price?.interval || 'month');
  const count = Number(price?.recurring?.interval_count || price?.interval_count) || 1;
  const months = interval === 'year' ? 12 * count : (interval === 'week' ? count / 4.345 : count);
  if (!months) return null;
  return Math.round((unit * qty) / months);
};

// Stripe statuses that mean the provider is genuinely paying right now.
const SUBSCRIPTION_ON_STATUSES = new Set(['active', 'trialing']);
const SUBSCRIPTION_WARN_STATUSES = new Set(['past_due', 'incomplete']);
const subscriptionBannerState = (status) => {
  const value = String(status || '').trim().toLowerCase();
  if (SUBSCRIPTION_ON_STATUSES.has(value)) return 'on';
  if (SUBSCRIPTION_WARN_STATUSES.has(value)) return 'warn';
  return 'off';
};

let leadAttributionColumnsReady = false;
// Attribution columns are added with raw SQL rather than a Prisma migration
// because the deploy pipeline only runs `prisma generate`, never
// `migrate deploy` - adding fields to schema.prisma alone would not create
// them. This matches how sessionId and adminStatus are handled.
async function ensureLeadAttributionColumns() {
  if (leadAttributionColumnsReady) return;
  const cols = [
    ['gclid', 'TEXT'], ['fbclid', 'TEXT'],
    ['firstChannel', 'TEXT'], ['firstSource', 'TEXT'], ['firstMedium', 'TEXT'],
    ['firstCampaign', 'TEXT'], ['firstTerm', 'TEXT'], ['firstContent', 'TEXT'],
    ['firstLandingPage', 'TEXT'], ['firstReferrer', 'TEXT'], ['firstTouchAt', 'TIMESTAMPTZ'],
    ['lastChannel', 'TEXT'], ['lastSource', 'TEXT'], ['lastMedium', 'TEXT'],
    ['lastCampaign', 'TEXT'], ['lastTerm', 'TEXT'], ['lastContent', 'TEXT'],
    ['lastLandingPage', 'TEXT'], ['lastReferrer', 'TEXT'], ['lastTouchAt', 'TIMESTAMPTZ']
  ];
  for (const [name, type] of cols) {
    await prisma.$executeRawUnsafe(`ALTER TABLE "Lead" ADD COLUMN IF NOT EXISTS "${name}" ${type}`);
  }
  await prisma.$executeRawUnsafe(`CREATE INDEX IF NOT EXISTS idx_lead_first_channel ON "Lead"("firstChannel")`);
  leadAttributionColumnsReady = true;
}

const SEARCH_ENGINE_HOSTS = [
  { rx: /(^|\.)google\./i, source: 'google' },
  { rx: /(^|\.)bing\.com$/i, source: 'bing' },
  { rx: /(^|\.)duckduckgo\.com$/i, source: 'duckduckgo' },
  { rx: /(^|\.)search\.yahoo\./i, source: 'yahoo' },
  { rx: /(^|\.)ecosia\.org$/i, source: 'ecosia' },
  { rx: /(^|\.)brave\.com$/i, source: 'brave' }
];
const SOCIAL_HOSTS = [
  { rx: /(^|\.)(facebook|fb)\.com$/i, source: 'facebook' },
  { rx: /(^|\.)instagram\.com$/i, source: 'instagram' },
  { rx: /(^|\.)linkedin\.com$/i, source: 'linkedin' },
  { rx: /(^|\.)(x|twitter)\.com$/i, source: 'twitter' },
  { rx: /(^|\.)tiktok\.com$/i, source: 'tiktok' }
];
const PAID_MEDIA = /^(cpc|ppc|paidsearch|paid_search|paid-social|paidsocial|display|cpm|cpv|banner|retargeting)$/i;

const hostOf = (url) => {
  try { return new URL(String(url)).hostname.toLowerCase(); } catch (_) { return ''; }
};

// Classify one touch into a channel. Never guesses: anything that cannot be
// determined comes back as 'direct' (no referrer) or 'unknown'.
function classifyTraffic({ source, medium, gclid, fbclid, referrer } = {}) {
  const src = String(source || '').trim().toLowerCase();
  const med = String(medium || '').trim().toLowerCase();

  if (gclid) return 'google_paid';
  if (fbclid) return 'meta_paid';

  if (src && med) {
    if (/google/.test(src) && PAID_MEDIA.test(med)) return 'google_paid';
    if (/(facebook|instagram|meta|fb|ig)/.test(src) && PAID_MEDIA.test(med)) return 'meta_paid';
    if (PAID_MEDIA.test(med)) return 'other_paid';
    if (/^(organic)$/.test(med)) {
      if (/google/.test(src)) return 'google_organic';
      if (/bing/.test(src)) return 'bing_organic';
      return 'other_organic';
    }
    if (/^(referral|referrer)$/.test(med)) return 'referral';
    if (/^(email|newsletter)$/.test(med)) return 'email';
  }

  const host = hostOf(referrer);
  if (!host) return src || med ? 'unknown' : 'direct';
  if (/(^|\.)besthospice\.com$/i.test(host)) return 'direct';
  // syndicatedsearch.goog is Google's Search Partners network, which serves
  // paid ads on third-party sites. It is currently the top referrer, and
  // treating it as organic or referral would understate ad-driven traffic.
  if (/(^|\.)syndicatedsearch\.goog$/i.test(host)) return 'google_paid';
  if (/(^|\.)googleadservices\.com$/i.test(host) || /(^|\.)doubleclick\.net$/i.test(host)) return 'google_paid';
  const engine = SEARCH_ENGINE_HOSTS.find((e) => e.rx.test(host));
  if (engine) return engine.source === 'google' ? 'google_organic'
    : engine.source === 'bing' ? 'bing_organic' : 'other_organic';
  if (SOCIAL_HOSTS.some((h) => h.rx.test(host))) return 'referral';
  return 'referral';
}

const attrStr = (v, max = 512) => {
  const out = String(v == null ? '' : v).trim();
  return out ? out.slice(0, max) : null;
};
const attrDate = (v) => {
  if (!v) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
};

// Both paths classify only recorded visits, never an absent analytics payload.
function hasRecordedTouches(raw) {
  return [raw?.first, raw?.last].every(t => t && typeof t === 'object' &&
    typeof t.landingPage === 'string' && t.landingPage.startsWith('/'));
}
function normalizeAttribution(raw) {
  const a = raw && typeof raw === 'object' ? raw : {};
  const first = a.first && typeof a.first === 'object' ? a.first : {};
  const last = a.last && typeof a.last === 'object' ? a.last : {};
  const gclid = attrStr(a.gclid || last.gclid || first.gclid, 255);
  const fbclid = attrStr(a.fbclid || last.fbclid || first.fbclid, 255);

  // The HTTP referrer on a submission is usually our own results page.
  const origin = value => {
    try {
      const url = new URL(value);
      if (/^https?:$/.test(url.protocol)) return url.origin;
    } catch (_) {}
    return null;
  };
  const firstReferrer = origin(first.referrer);
  const lastReferrer = origin(last.referrer);
  const page = value => {
    const path = typeof value === 'string' && value.split(/[?#]/, 1)[0];
    return path && /^\/(?!\/)[a-z0-9._/-]{0,240}$/i.test(path) ? path : null;
  };

  return {
    gclid,
    fbclid,
    firstChannel: classifyTraffic({ source: first.source, medium: first.medium, gclid: a.first ? first.gclid : gclid, fbclid: a.first ? first.fbclid : fbclid, referrer: firstReferrer }),
    firstSource: attrStr(first.source, 255),
    firstMedium: attrStr(first.medium, 255),
    firstCampaign: attrStr(first.campaign, 255),
    firstTerm: attrStr(first.term, 255),
    firstContent: attrStr(first.content, 255),
    firstLandingPage: page(first.landingPage),
    firstReferrer,
    firstTouchAt: attrDate(first.at),
    lastChannel: classifyTraffic({ source: last.source, medium: last.medium, gclid: a.last ? last.gclid : gclid, fbclid: a.last ? last.fbclid : fbclid, referrer: lastReferrer }),
    lastSource: attrStr(last.source, 255),
    lastMedium: attrStr(last.medium, 255),
    lastCampaign: attrStr(last.campaign, 255),
    lastTerm: attrStr(last.term, 255),
    lastContent: attrStr(last.content, 255),
    lastLandingPage: page(last.landingPage),
    lastReferrer,
    lastTouchAt: attrDate(last.at)
  };
}

// Keep the two coverage paths identical. Only store the classified channels
// and a public path. Malformed or missing attribution cannot block a request.
function coverageAttribution(raw) {
  try {
    if (!hasRecordedTouches(raw)) return {};
    const { firstChannel, lastChannel, firstLandingPage } = normalizeAttribution(raw);
    return { firstChannel, lastChannel, firstLandingPage };
  } catch (_) {
    return {};
  }
}

async function saveLeadAttribution(leadId, raw) {
  if (!leadId || !hasRecordedTouches(raw)) return;
  try {
    await ensureLeadAttributionColumns();
    const a = normalizeAttribution(raw);
    const keys = Object.keys(a);
    const sets = keys.map((k, i) => `"${k}" = $${i + 1}`).join(', ');
    await prisma.$executeRawUnsafe(
      `UPDATE "Lead" SET ${sets} WHERE id = $${keys.length + 1}`,
      ...keys.map((k) => a[k]), leadId
    );
  } catch (err) {
    // Attribution must never be able to fail a lead submission.
    console.error('Lead attribution save failed', err?.message || err);
  }
}

async function ensureLeadAdminStatusColumns() {
  if (leadAdminStatusColumnReady) return;
  await prisma.$executeRawUnsafe(`ALTER TABLE "Lead" ADD COLUMN IF NOT EXISTS "adminStatus" TEXT`);
  await prisma.$executeRawUnsafe(`ALTER TABLE "Lead" ADD COLUMN IF NOT EXISTS "adminProviderId" TEXT`);
  leadAdminStatusColumnReady = true;
}

// --- SEO / programmatic helpers ---
const slugify = (str) =>
  String(str || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);

const serviceConfig = {
  'hospice-care': {
    localNotes: 'Families in {stateName} often need hospice care that can start quickly, with in-home options, reliable after-hours nursing support, and clear guidance on Medicare eligibility and coverage. When comparing providers in {stateName}, ask how fast intake can begin, whether care is available on weekends and overnight, and how the team communicates with family members who live out of state.',
    name: 'Hospice Care',
    direct:
      'Hospice care in {cityState} focuses on comfort, dignity, and quality of life when curative treatment is no longer the goal. Families in {cityState} need fast access to compassionate nursing teams, clear communication about what Medicare covers, and dependable support whether care is provided at home, in assisted living, or in an inpatient facility.',
    cost: 'Most hospice care in {stateName} is covered by Medicare Part A and many private insurers. Medicare typically covers nursing visits, comfort medications, medical equipment, aide services, social work, and counseling at little to no out-of-pocket cost. Out-of-pocket costs are generally limited to room-and-board in certain facility settings. Providers verify insurance eligibility and explain costs before services begin.',
    eligibility:
      'Hospice care is appropriate when a physician certifies a terminal illness with a prognosis of 6 months or less and the patient chooses comfort-focused over curative care. Common qualifying conditions include advanced cancer, end-stage heart or lung disease, late-stage dementia, kidney failure, and ALS. Families can also ask a provider to conduct a free eligibility review.',
    faq: [
      ['What does hospice care mean?', 'Hospice care centers on comfort, dignity, and quality of life for patients nearing the end of life. Instead of curative treatment, hospice focuses on pain and symptom relief, emotional support, and family guidance.'],
      ['Is hospice care only provided at home?', 'No. Hospice care can be provided at home, in an assisted living facility, in a nursing home, or in a dedicated inpatient hospice facility. Most families prefer home-based hospice when possible.'],
      ['How quickly can hospice care start?', 'Many providers can begin services within 24–48 hours after a physician certifies eligibility. In urgent situations, some agencies offer same-day intake.'],
      ['Does Medicare cover hospice care costs?', 'Yes. Medicare Part A covers most hospice services at little to no out-of-pocket cost, including nursing visits, medications for symptom control, medical equipment, and counseling. Eligibility requires a terminal diagnosis with a 6-month prognosis.'],
      ['Who is on the hospice care team?', 'A hospice team typically includes registered nurses, physicians, home health aides, social workers, chaplains, and bereavement counselors — all working together to support both the patient and the family.'],
      ['How do I find hospice care providers near me?', 'Compare hospices by ZIP using public Medicare data. To ask for a call, submit a separate free request to participating providers. Each office confirms availability.'],
      ['What is the difference between hospice and palliative care?', 'Hospice care is for patients who have stopped curative treatment and have a prognosis of 6 months or less. Palliative care can begin at any stage of illness alongside curative treatment, focusing on symptom relief and quality of life.'],
      ['Can a patient leave hospice care?', 'Yes. Patients can revoke hospice benefits at any time and return to curative treatment. They can re-enroll in hospice later if eligibility criteria are met again.']
    ]
  },
  'palliative-care': {
    localNotes: 'In {stateName}, palliative care is commonly used alongside treatment to manage pain, symptoms, and care coordination close to home.',
    name: 'Palliative Care',
    direct:
      'Palliative care in {cityState} supports comfort and quality of life at any stage of serious illness, alongside curative treatments. Families want symptom relief, care coordination, and emotional support without stopping ongoing care.',
    cost: 'Coverage for palliative care in {stateName} varies by insurer and plan. Many services are covered under standard medical benefits; providers can verify your specific benefits.',
    eligibility:
      'Palliative care is appropriate at any stage of serious illness when extra support for symptoms, stress, or decision-making is needed. A licensed provider confirms eligibility.',
    faq: [
      ['How is palliative different from hospice?', 'Palliative can be provided at any stage alongside treatments; hospice is for when comfort is the primary goal.'],
      ['Can I keep my current doctors?', 'Yes. Palliative teams coordinate with your existing doctors to support you.'],
      ['What symptoms can palliative help with?', 'Pain, breathlessness, nausea, fatigue, anxiety, and more.'],
      ['Is palliative covered by insurance?', 'Many plans cover palliative visits; providers can check your benefits.'],
      ['Does palliative require stopping treatment?', 'No. You can continue treatments while receiving palliative support.']
    ]
  },
  'home-care': {
    localNotes: 'Home care in {stateName} is frequently used for daily living support, respite for caregivers, and help with mobility and meals.',
    name: 'Home Care',
    direct:
      'Home care in {cityState} focuses on daily living support so people can remain at home. Families seek help with bathing, mobility, meals, companionship, and basic health oversight.',
    cost: 'Home care coverage in {stateName} depends on insurance and service type. Some services are private-pay; others may be covered under long-term care or specific medical benefits.',
    eligibility:
      'Home care is chosen when daily living help is needed. A provider will clarify which services are available and how they are funded.',
    faq: [
      ['What does home care include?', 'Help with bathing, dressing, meals, light housekeeping, mobility, and companionship.'],
      ['Is home care medical?', 'Non-medical home care focuses on daily living support; some agencies also offer skilled services.'],
      ['How often can visits occur?', 'Visits can range from a few hours to live-in support, depending on your needs and agency.'],
      ['Is home care covered?', 'Some policies cover parts of home care; many services are private-pay. Agencies can verify benefits.'],
      ['Can I combine home care with hospice or palliative?', 'Yes, daily living support can complement hospice or palliative teams.']
    ]
  }
};

const HUB_LONGFORM_CONTENT = {
  'hospice-care': {
    title: 'Hospice Care Guide: What It Is, Who Needs It, and How to Choose',
    intro: [
      'Hospice care is specialized, comfort-focused support for people living with a terminal illness when the goal of care shifts from cure to quality of life. Families often hear the word hospice during one of the most emotional periods of their lives, and many are unsure what it really means. In practice, hospice is a coordinated care model that helps patients stay comfortable and supported while helping loved ones make informed decisions and avoid unnecessary stress.',
      'Hospice is not abandonment of care. It is active care with a different priority. Instead of repeated hospital visits and aggressive treatment side effects, the hospice model prioritizes pain relief, symptom management, dignity, and family support. Many families report that hospice gave them a clearer plan, better communication, and more peaceful time together at home.',
      'Best Hospice and Home Health helps families compare providers by location so they can quickly find agencies with the right coverage area, care philosophy, and communication style.'
    ],
    sections: [
      {
        heading: 'Who Hospice Care Is For',
        paragraphs: [
          'Hospice is most often appropriate when a doctor believes a patient may have six months or less to live if the illness follows its typical course. Common conditions include advanced cancer, end-stage heart or lung disease, late-stage dementia, kidney failure, and neurologic conditions such as ALS.',
          'Eligibility is based on medical criteria and physician certification, but the family decision is just as important. Hospice is usually the right fit when treatment burden outweighs benefit, symptoms are difficult to control, and the patient wants comfort-focused support.',
          'Choosing hospice does not lock a patient in forever. A patient can revoke hospice if they want to return to curative treatment, and can re-enroll later if eligibility criteria are met again.'
        ]
      },
      {
        heading: 'What Hospice Services Include',
        paragraphs: [
          'A hospice care plan is delivered by an interdisciplinary team that may include a physician, registered nurse, hospice aide, social worker, chaplain, bereavement counselor, and trained volunteers. Together they manage pain and symptoms while supporting emotional, practical, and spiritual needs.',
          'Typical services include nursing visits, comfort medications related to the terminal diagnosis, durable medical equipment such as oxygen or a hospital bed, aide support for personal care, caregiver training, and 24/7 on-call support for urgent symptom changes.',
          'Hospice can be delivered in multiple settings: private home, assisted living, skilled nursing, hospice house, or inpatient unit. Most families prefer home-based hospice when feasible because it keeps routines and surroundings familiar.'
        ]
      },
      {
        heading: 'How to Choose the Right Hospice Provider',
        paragraphs: [
          'Families should compare more than one provider whenever possible. Ask how quickly intake can happen, whether nurses are available after hours, how often routine visits occur, and how emergencies are handled overnight or on weekends.',
          'Quality signals include clear communication, realistic care planning, responsive call-back times, and strong caregiver education. It is also important to ask if the agency has experience with your loved one’s diagnosis, whether they coordinate medication delivery quickly, and how they support family grief before and after loss.',
          'Use provider profiles to verify service area, phone and website contact details, and available care types. A strong provider relationship starts with fast response and transparent expectations.'
        ]
      },
      {
        heading: 'Medicare and Hospice Coverage',
        paragraphs: [
          'For most eligible beneficiaries, Medicare Part A covers hospice care with minimal out-of-pocket cost. Coverage usually includes nursing services, hospice aide support, social work, chaplain services, comfort medications tied to the terminal diagnosis, and medical equipment.',
          'Medicare hospice benefit periods include two 90-day periods followed by unlimited 60-day recertification periods as long as eligibility continues. Patients may have small copays in limited scenarios, but most core hospice services are fully covered.',
          'Private insurance and Medicaid may also cover hospice care, but benefits vary by plan and state. A quality provider verifies coverage quickly and explains exactly what is and is not included before services begin.'
        ]
      },
      {
        heading: 'Common Questions Families Ask',
        paragraphs: [
          'Families often ask whether hospice means giving up. In reality, hospice means changing the goal from cure to comfort while still receiving intensive support. Others ask whether hospice can start too early; most providers say earlier enrollment improves comfort and reduces crisis-driven decisions.',
          'Another frequent concern is whether care can continue if a patient lives beyond six months. The answer is yes if recertification shows continued eligibility. Families also ask whether they can change agencies; they can. Patients and representatives maintain choice.',
          'The best next step is usually to speak with a provider directly, review response expectations, and confirm how the team will support both patient comfort and caregiver resilience.'
        ]
      }
    ]
  },
  'palliative-care': {
    title: 'Palliative Care Guide: Symptom Relief, Care Coordination, and Coverage',
    intro: [
      'Palliative care is specialized medical support for people with serious illness at any stage, including during active treatment. The focus is relief of pain, symptoms, stress, and decision burden. Unlike hospice, palliative care does not require stopping curative treatment.',
      'Many families benefit from palliative care earlier than they expect. When symptoms are controlled and communication improves, patients often feel stronger and more informed. Palliative teams help coordinate specialists, clarify treatment goals, and reduce emergency utilization.',
      'Best Hospice and Home Health helps families locate palliative-capable providers and compare options in their state and city.'
    ],
    sections: [
      {
        heading: 'How Palliative Care Differs from Hospice',
        paragraphs: [
          'Both hospice and palliative care prioritize comfort and quality of life, but they are not the same program. Hospice is generally for end-of-life care when curative treatment is no longer pursued. Palliative care can begin at diagnosis and run alongside chemotherapy, dialysis, heart failure treatment, or other curative plans.',
          'A practical way to think about this is timing and treatment intent. Palliative care is an added layer of support during serious illness. Hospice is a full care model when comfort becomes the primary goal.'
        ]
      },
      {
        heading: 'Who Benefits Most from Palliative Care',
        paragraphs: [
          'Patients with cancer, COPD, congestive heart failure, kidney disease, neurologic illness, dementia, and other complex conditions often benefit from palliative services. Frequent hospitalizations, uncontrolled symptoms, and caregiver burnout are strong indicators it is time to request a palliative consult.',
          'Palliative teams are especially helpful when families face hard choices or conflicting specialist recommendations. They translate complex medical options into clear tradeoffs and align care plans with patient values.'
        ]
      },
      {
        heading: 'What Palliative Teams Actually Do',
        paragraphs: [
          'Core services include advanced symptom management, medication optimization, goals-of-care conversations, psychosocial support, and care coordination across clinics, hospitals, and home settings.',
          'Palliative clinicians also support advance care planning such as healthcare proxy, advance directive, and code-status conversations. This planning reduces confusion during urgent events and helps families feel prepared.'
        ]
      },
      {
        heading: 'Insurance Coverage and Cost Expectations',
        paragraphs: [
          'Coverage depends on where and how services are delivered. Hospital and clinic-based palliative consults are often billed under standard medical benefits, including Medicare Part B and many private plans. Home-based palliative programs may vary by insurer and region.',
          'Because benefit design differs, families should confirm copays, visit limits, telehealth availability, and referral requirements. Providers can usually help verify this before ongoing care begins.'
        ]
      },
      {
        heading: 'How to Get Started',
        paragraphs: [
          'Ask your current physician directly for a palliative care referral and explain the symptoms or care-planning gaps you want help with. You can also contact local providers to confirm service area and intake timelines.',
          'When comparing options, ask about response times, after-hours access, care team composition, and coordination with your existing doctors. Fast communication and clear handoffs are key quality markers.'
        ]
      }
    ]
  },
  'home-care': {
    title: 'Home Care Guide: Types, Costs, Insurance, and Provider Selection',
    intro: [
      'Home care helps people remain safe and supported in familiar surroundings. Families often use home care after hospitalization, during chronic illness, or when day-to-day tasks become difficult for an older adult living at home.',
      'The most common source of confusion is the difference between non-medical home care and skilled home health care. These are different service models, billed differently, and delivered by different staff types.',
      'Best Hospice and Home Health helps families compare local home care options by city and state so they can match services to need and budget.'
    ],
    sections: [
      {
        heading: 'Non-Medical Home Care vs. Skilled Home Health',
        paragraphs: [
          'Non-medical home care includes support with activities of daily living such as bathing, dressing, meal preparation, companionship, mobility support, and respite for family caregivers. These services are usually arranged directly and often paid privately.',
          'Skilled home health care is clinical care ordered by a physician and delivered by licensed clinicians such as RNs and therapists. It may include wound care, medication management, physical therapy, and post-acute monitoring.'
        ]
      },
      {
        heading: 'Typical Home Care Costs',
        paragraphs: [
          'Costs vary by geography, schedule, and service complexity. Non-medical care is commonly billed hourly, while skilled visits are often billed per visit and may be covered when eligibility requirements are met.',
          'Families should ask for a written rate sheet, minimum-hour rules, overtime/holiday pricing, and cancellation terms. Transparent agencies provide clear documentation and avoid surprise billing.'
        ]
      },
      {
        heading: 'What Insurance May Cover',
        paragraphs: [
          'Medicare usually covers skilled home health when criteria are met, but generally does not cover long-duration custodial support such as routine bathing or meal prep without a skilled need. Medicaid coverage varies by state and waiver availability.',
          'Long-term care insurance may cover non-medical services depending on policy terms. Families should request pre-authorization guidance and direct insurer verification from the provider when possible.'
        ]
      },
      {
        heading: 'How to Choose a Home Care Provider',
        paragraphs: [
          'Ask about caregiver screening, supervision, backup coverage, and continuity plans when a regular caregiver is unavailable. Reliability and consistency are often more important than a small hourly price difference.',
          'Confirm whether the provider can scale from part-time to higher-intensity schedules if needs change. Strong agencies can adapt care plans quickly and coordinate with hospice or palliative teams when appropriate.'
        ]
      },
      {
        heading: 'When Home Care Is Not Enough',
        paragraphs: [
          'If safety risks become severe, nighttime needs increase beyond available support, or medical complexity rises sharply, families may need higher-acuity options. In those cases, a provider can help evaluate facility-based care or layered services.',
          'Early planning is essential. Reviewing backup pathways before a crisis helps families avoid rushed decisions and maintain continuity for the patient.'
        ]
      }
    ]
  }
};

const stateNameMap = {
  al: 'Alabama', ak: 'Alaska', az: 'Arizona', ar: 'Arkansas', ca: 'California', co: 'Colorado', ct: 'Connecticut',
  de: 'Delaware', fl: 'Florida', ga: 'Georgia', hi: 'Hawaii', id: 'Idaho', il: 'Illinois', in: 'Indiana', ia: 'Iowa',
  ks: 'Kansas', ky: 'Kentucky', la: 'Louisiana', me: 'Maine', md: 'Maryland', ma: 'Massachusetts', mi: 'Michigan',
  mn: 'Minnesota', ms: 'Mississippi', mo: 'Missouri', mt: 'Montana', ne: 'Nebraska', nv: 'Nevada', nh: 'New Hampshire',
  nj: 'New Jersey', nm: 'New Mexico', ny: 'New York', nc: 'North Carolina', nd: 'North Dakota', oh: 'Ohio', ok: 'Oklahoma',
  or: 'Oregon', pa: 'Pennsylvania', ri: 'Rhode Island', sc: 'South Carolina', sd: 'South Dakota', tn: 'Tennessee', tx: 'Texas',
  ut: 'Utah', vt: 'Vermont', va: 'Virginia', wa: 'Washington', wv: 'West Virginia', wi: 'Wisconsin', wy: 'Wyoming'
};

// Reverse of stateNameMap. Internal links must point at the surviving dynamic
// location URLs directly rather than routing users through a 301.
const STATE_CODE_BY_NAME = Object.entries(stateNameMap)
  .reduce((acc, [code, name]) => { acc[String(name).toLowerCase()] = code; return acc; }, {});
function stateCodeFromName(name) {
  return STATE_CODE_BY_NAME[String(name || '').trim().toLowerCase()] || '';
}
// Canonical location URL for a city, falling back to the state hub when the
// state cannot be resolved, so we never emit a broken link.
function cityPageUrl(city, stateName, serviceKey = 'hospice-care') {
  const code = stateCodeFromName(stateName);
  if (!code) return `/${serviceKey}`;
  return `/${serviceKey}/${slugify(city)}-${code}`;
}


const EASTERN_HOUR_FORMATTER = new Intl.DateTimeFormat('en-US', {
  timeZone: 'America/New_York',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false
});
const EASTERN_WEEKDAY_FORMATTER = new Intl.DateTimeFormat('en-US', {
  timeZone: 'America/New_York',
  weekday: 'short'
});

function getEasternHalfHourSlot(dateValue) {
  if (!dateValue) return null;
  const date = new Date(dateValue);
  if (Number.isNaN(date.getTime())) return null;
  const parts = EASTERN_HOUR_FORMATTER.formatToParts(date);
  const hourText = parts.find((p) => p.type === 'hour')?.value || '';
  const minuteText = parts.find((p) => p.type === 'minute')?.value || '';
  const hour = Number.parseInt(hourText, 10);
  const minute = Number.parseInt(minuteText, 10);
  if (!Number.isFinite(hour) || hour < 0 || hour > 23) return null;
  if (!Number.isFinite(minute) || minute < 0 || minute > 59) return null;
  return (hour * 2) + (minute >= 30 ? 1 : 0);
}

function getEasternWeekdayIndex(dateValue) {
  if (!dateValue) return null;
  const date = new Date(dateValue);
  if (Number.isNaN(date.getTime())) return null;
  const day = EASTERN_WEEKDAY_FORMATTER.format(date);
  const map = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
  return map[day] ?? null;
}

function formatDateISO(dt = new Date()) {
  return dt.toISOString().split('T')[0];
}
// Basic PHI keyword detector (lightweight guardrail)
function maybePhi(text) {
  if (!text) return false;
  const lower = text.toLowerCase();
  const phiKeywords = ['diagnosis', 'medication', 'prescription', 'ssn', 'social security', 'mrn', 'medical record', 'hipaa', 'treatment', 'symptom', 'disease', 'blood pressure'];
  return phiKeywords.some((k) => lower.includes(k));
}

function normalizeStateLabel(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  const lower = raw.toLowerCase();
  if (stateNameMap[lower]) return stateNameMap[lower];
  if (raw.length === 2 && stateNameMap[raw.toLowerCase()]) return stateNameMap[raw.toLowerCase()];
  return raw.replace(/\b\w/g, (m) => m.toUpperCase());
}

function stateCandidatesFromSlug(stateSlug) {
  const slug = String(stateSlug || '').trim().toLowerCase();
  if (!slug) return [];
  const directName = stateNameMap[slug];
  if (directName) return [slug, slug.toUpperCase(), directName];
  const byName = Object.entries(stateNameMap).find(([, name]) => slugify(name) === slug);
  if (byName) return [byName[0], byName[0].toUpperCase(), byName[1]];
  return [slug, slug.toUpperCase(), slug];
}

// Stripe webhook needs raw body
// Each Stripe webhook destination has its own signing secret. Pick up every
// env var whose name starts with STRIPE_WEBHOOK_SECRET, whatever the suffix or
// its casing, so adding a destination only means adding a variable.
const stripeWebhookSecrets = () => Object.keys(process.env)
  .filter((k) => k.toUpperCase().startsWith('STRIPE_WEBHOOK_SECRET'))
  .sort()
  .map((k) => String(process.env[k] || '').trim())
  .filter((v) => v.startsWith('whsec_'));

app.post('/api/stripe/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const secrets = stripeWebhookSecrets();
  if (!stripe || !secrets.length) {
    return res.status(500).send('Stripe not configured');
  }
  const sig = req.headers['stripe-signature'];
  let event = null;
  let lastErr = null;
  for (const secret of secrets) {
    try {
      event = stripe.webhooks.constructEvent(req.body, sig, secret);
      break;
    } catch (err) {
      lastErr = err;
    }
  }
  if (!event) {
    console.error(`Stripe webhook signature verification failed against ${secrets.length} secret(s)`, lastErr);
    return res.status(400).send(`Webhook Error: ${lastErr ? lastErr.message : 'signature mismatch'}`);
  }

  try {
    await ensureProviderStripeColumns();

    const setSubscription = async (providerId, fields) => {
      if (!providerId) return;
      await prisma.$executeRawUnsafe(
        `UPDATE "Provider"
         SET "stripeCustomerId" = COALESCE($1, "stripeCustomerId"),
             "stripeSubscriptionId" = COALESCE($2, "stripeSubscriptionId"),
             "subscriptionStatus" = COALESCE($3, "subscriptionStatus"),
             "currentPeriodEnd" = COALESCE($4, "currentPeriodEnd"),
             "subscriptionMonthlyCents" = COALESCE($5, "subscriptionMonthlyCents")
         WHERE "id" = $6`,
        fields.customerId || null,
        fields.subscriptionId || null,
        fields.status || null,
        fields.periodEnd ? new Date(fields.periodEnd * 1000) : null,
        Number.isFinite(fields.monthlyCents) ? fields.monthlyCents : null,
        providerId
      );
    };

    // Older subscriptions lack location metadata. Retain their stored ID fallback.
    const providerIdForSubscription = async (subscription) => {
      const fromMetadata = subscription?.metadata?.providerId;
      if (fromMetadata) return fromMetadata;
      const rows = await prisma.$queryRaw`
        SELECT id FROM "Provider"
        WHERE "stripeSubscriptionId" = ${String(subscription?.id || '')}
           OR "stripeCustomerId" = ${String(subscription?.customer || '')}
        LIMIT 1
      `;
      return rows?.[0]?.id || null;
    };

    if (event.type === 'checkout.session.completed') {
      const session = event.data.object;
      const providerId = session.metadata?.providerId;
      if (providerId) {
        let status = 'active';
        let periodEnd = null;
        let monthlyCents = null;
        if (session.subscription && stripe) {
          try {
            const sub = await stripe.subscriptions.retrieve(String(session.subscription));
            status = sub.status || 'active';
            periodEnd = subscriptionPeriodEnd(sub);
            monthlyCents = subscriptionMonthlyCents(sub);
          } catch (subErr) {
            console.error('Could not retrieve subscription after checkout', subErr?.message || subErr);
          }
        }
        await setSubscription(providerId, {
          customerId: session.customer ? String(session.customer) : null,
          subscriptionId: session.subscription ? String(session.subscription) : null,
          status,
          periodEnd,
          monthlyCents
        });
        // Checkout never edits listing visibility, ranking or notification settings.
      }
    } else if (event.type === 'customer.subscription.updated' || event.type === 'customer.subscription.created') {
      const sub = event.data.object;
      const providerId = await providerIdForSubscription(sub);
      await setSubscription(providerId, {
        customerId: sub.customer ? String(sub.customer) : null,
        subscriptionId: sub.id ? String(sub.id) : null,
        status: sub.status || null,
        periodEnd: subscriptionPeriodEnd(sub),
        monthlyCents: subscriptionMonthlyCents(sub)
      });
    } else if (event.type === 'customer.subscription.deleted') {
      const sub = event.data.object;
      const providerId = await providerIdForSubscription(sub);
      if (providerId) {
        await prisma.$executeRawUnsafe(
          `UPDATE "Provider" SET "subscriptionStatus" = 'canceled' WHERE "id" = $1`,
          providerId
        );
        // Cancellation changes the analytics subscription only.
        await logAdminAction(
          'system', 'PROVIDER_SUBSCRIPTION_CANCELED', providerId,
          { reason: 'subscription canceled' },
          hashIp(req.ip || '')
        );
      }
    } else if (event.type === 'invoice.payment_failed' || event.type === 'invoice.paid') {
      const invoice = event.data.object;
      if (invoice.subscription && stripe) {
        try {
          const sub = await stripe.subscriptions.retrieve(String(invoice.subscription));
          const providerId = await providerIdForSubscription(sub);
          await setSubscription(providerId, {
            customerId: sub.customer ? String(sub.customer) : null,
            subscriptionId: sub.id ? String(sub.id) : null,
            status: sub.status || null,
            periodEnd: subscriptionPeriodEnd(sub),
            monthlyCents: subscriptionMonthlyCents(sub)
          });
        } catch (invErr) {
          console.error('Could not sync subscription from invoice event', invErr?.message || invErr);
        }
      }
    }
    res.json({ received: true });
  } catch (err) {
    console.error('Stripe webhook handling failed', err);
    res.status(500).send('Webhook handler error');
  }
});

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.get('/healthz', (_req, res) => res.status(200).send('ok'));

app.use((_req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

app.use((req, res, next) => {
  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const host = hostHeader.replace(/:\d+$/, '');
  let proto = (req.headers['x-forwarded-proto'] || req.protocol || '').split(',')[0].trim();
  const cfVisitor = String(req.headers['cf-visitor'] || '').trim();
  if (cfVisitor && !proto) {
    try {
      proto = JSON.parse(cfVisitor).scheme || proto;
    } catch (_err) {
      // Ignore malformed Cloudflare visitor header.
    }
  }
  if (host && host.includes('besthospice.com')) {
    const needsRedirect = host !== CANONICAL_HOST || proto !== CANONICAL_PROTOCOL;
    if (needsRedirect && (req.method === 'GET' || req.method === 'HEAD')) {
      return res.redirect(301, `${CANONICAL_DOMAIN}${req.originalUrl}`);
    }
  }
  return next();
});

// Count successful document responses independently of optional browser analytics.
// Only an allowlisted public route and an Eastern day reach the counter. Never
// store visitor IDs, click IDs, query strings, IPs, ZIPs or individual requests.
const adLandingPaths = new Set([
  ...['phoenix','tucson','chandler','mesa','scottsdale','glendale','fountain-hills']
    .map(city => '/hospice-care/' + city + '-az'),
  '/search.html', '/guides/how-to-pay-for-hospice-care-arizona'
]);
let landingTable;
function ensureLandingTable() {
  return landingTable ||= prisma.$executeRaw`
    CREATE TABLE IF NOT EXISTS ad_landing_totals (
      day DATE NOT NULL, page TEXT NOT NULL, responses INTEGER NOT NULL,
      PRIMARY KEY (day, page)
    )`.catch(err => { landingTable = null; throw err; });
}
async function recordAdLanding(page) {
  await ensureLandingTable();
  await prisma.$executeRaw`
    INSERT INTO ad_landing_totals(day, page, responses)
    VALUES ((NOW() AT TIME ZONE 'America/New_York')::date, ${page}, 1)
    ON CONFLICT (day,page) DO UPDATE SET responses = ad_landing_totals.responses + 1`;
}
function countAdDocument(req, res, next) {
  const page = req.path.replace(/\/$/, '');
  if (req.method !== 'GET' || !adLandingPaths.has(page)) return next();
  const q = req.query;
  const marked = q.gclid || q.wbraid || q.gbraid ||
    (q.utm_source === 'google' && q.utm_medium === 'cpc');
  if (!marked || q.noanalytics === '1' ||
      /bot|spider|crawl|preview|facebookexternalhit|headless|lighthouse/i.test(req.headers['user-agent'] || '') ||
      /prefetch|prerender/i.test([req.headers.purpose, req.headers['sec-purpose']].join(' ')) ||
      (req.headers['sec-fetch-dest'] && req.headers['sec-fetch-dest'] !== 'document')) return next();
  res.once('finish', () => {
    if (res.statusCode === 200 && /^text\/html/i.test(res.getHeader('content-type') || '')) {
      recordAdLanding(page).catch(() => console.warn('Ad landing count unavailable'));
    }
  });
  next();
}
app.use(countAdDocument);

app.use((req, res, next) => {
  if ((req.method !== 'GET' && req.method !== 'HEAD') || !ADMIN_PROTECTED_PAGES.has(req.path)) {
    return next();
  }
  if (getAdminSession(req)) return next();
  const nextPath = encodeURIComponent(req.originalUrl || req.path || '/admin.html');
  return res.redirect(302, `/admin.html?next=${nextPath}`);
});

const { registerFamilySearch, directoryScores, isPublicHospice } = require('./family-hospice-search');
registerFamilySearch(app, prisma);

app.get('/api/admin/session', (req, res) => {
  const session = getAdminSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });
  return res.json({ ok: true, email: session.email });
});

async function handleAdminLogin(req, res, { redirectOnSuccess = false } = {}) {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const nextPathRaw = String(req.body?.next || req.query?.next || '').trim();
  const safeNextPath = nextPathRaw.startsWith('/') ? nextPathRaw : '/admin-main.html';
  const fail = (status, error) => {
    if (redirectOnSuccess) {
      return res.redirect(302, `/admin.html?error=${encodeURIComponent(error)}&next=${encodeURIComponent(safeNextPath)}`);
    }
    return res.status(status).json({ error });
  };
  try {
    const failedCount = await getAdminFailedLoginCount(req);
    if (failedCount >= ADMIN_LOGIN_FAILED_LIMIT) {
      return fail(429, 'Too many failed admin login attempts. Please try again later.');
    }
    if (!email || !password) {
      return fail(400, 'Email and password are required');
    }
    if (!ADMIN_CREDENTIALS_READY) {
      return res.status(500).json({ error: 'Admin login is not configured on this server.' });
    }
    if (email !== ADMIN_LOGIN_EMAIL) {
      await recordAdminFailedLogin(req);
      return fail(401, 'Invalid credentials');
    }
    const ok = await bcrypt.compare(password, ADMIN_PASSWORD_HASH);
    if (!ok) {
      await recordAdminFailedLogin(req);
      return fail(401, 'Invalid credentials');
    }
    const rememberDevice = req.body?.rememberDevice === true || req.body?.rememberDevice === 'true';
    const sessionSeconds = rememberDevice ? 30 * 24 * 60 * 60 : 12 * 60 * 60;
    const token = jwt.sign(
      { type: 'admin_session', email: ADMIN_LOGIN_EMAIL },
      ADMIN_SESSION_SECRET,
      { expiresIn: sessionSeconds }
    );
    setAdminSessionCookie(res, token, sessionSeconds);
    if (redirectOnSuccess) {
      return res.redirect(302, safeNextPath || '/admin.html');
    }
    return res.json({ ok: true, email: ADMIN_LOGIN_EMAIL });
  } catch (err) {
    console.error('Admin login failed', err);
    return fail(500, 'Server error');
  }
}

app.post('/api/admin/login', async (req, res) => {
  return handleAdminLogin(req, res, { redirectOnSuccess: false });
});

app.post('/admin/login', async (req, res) => {
  return handleAdminLogin(req, res, { redirectOnSuccess: true });
});

app.post('/api/admin/logout', (req, res) => {
  clearAdminSessionCookie(res);
  return res.json({ ok: true });
});

// Dynamic city/state pages (server-rendered from live DB for automatic updates)
app.get('/cities.html', async (_req, res) => {
  try {
    const providers = await prisma.provider.findMany({
      where: PUBLIC_PROVIDER_WHERE,
      select: {
        city: true,
        state: true,
        careType: true
      }
    });

    const grouped = {
      hospice: new Map(),
      palliative: new Map(),
      home: new Map()
    };

    for (const p of providers) {
      const city = String(p.city || '').trim();
      const stateLabel = normalizeStateLabel(p.state);
      if (!city || !stateLabel) continue;
      const careType = normalizeCareType(p.careType);
      if (!grouped[careType].has(stateLabel)) grouped[careType].set(stateLabel, new Set());
      grouped[careType].get(stateLabel).add(city);
    }

    const sectionHtml = (key, title) => {
      const stateNames = Array.from(grouped[key].keys()).sort((a, b) => a.localeCompare(b));
      if (!stateNames.length) {
        return `<section class="card content-section"><h2>${title}</h2><p class="text-muted">No cities listed yet.</p></section>`;
      }
      return `
        <section class="card content-section">
          <h2>${title}</h2>
          ${stateNames
            .map((stateName) => {
              const cityLinks = Array.from(grouped[key].get(stateName))
                .sort((a, b) => a.localeCompare(b))
                .map((city) => `<li><a href="${cityPageUrl(city, stateName)}">${city}, ${stateName}</a></li>`)
                .join('');
              return `
                <h3 class="mt-sm">${stateName}</h3>
                <ul class="link-list">
                  ${Array.from(grouped[key].get(stateName))
                    .sort((a, b) => a.localeCompare(b))
                    .map((city) => `<li><a href="${cityPageUrl(city, stateName)}">${city}, ${stateName}<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M7 4l6 6-6 6"/></svg></a></li>`)
                    .join('')}
                </ul>`;
            })
            .join('')}
        </section>
      `;
    };

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Browse Cities We Serve | Best Hospice and Home Health</title>
  <meta name="description" content="Browse cities with active hospice, palliative, and home care providers listed on Best Hospice and Home Health." />
  <link rel="canonical" href="${CANONICAL_DOMAIN}/cities.html" />
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

  <link rel="stylesheet" href="/styles-modern.css" />
  <link rel="stylesheet" href="/styles/main.css" />
  <script src="/abel-chat.js" defer></script>
  <script src="/cookie-consent.js" defer></script>
  <script src="/analytics-tracker.js" defer></script>
  <script src="/attribution.js" defer></script>
  <script src="/marketing-consent-loader.js" defer></script>
<link rel="stylesheet" href="/styles/site-theme.css?v=1">
</head>
<body>
  <div class="page-shell">
    <header class="hero page-hero">
      <div class="hero-top site-nav">
        <div class="brand">
          <img src="/BestHospiceandHomeHealthNew.png" alt="Best Hospice and Home Health logo" class="brand-logo">
        </div>
        <button class="menu-toggle" aria-label="Toggle menu" aria-expanded="false">
          <span></span><span></span><span></span>
        </button>
        <div class="top-links" id="topLinks">
          <a class="pill ghost-pill" href="/">Main Menu</a>
          <a class="pill ghost-pill" href="/locations.html">Locations We Currently Serve</a>
          <a class="pill ghost-pill" href="/cities.html">Browse Cities</a>
          <a class="pill ghost-pill" href="/education.html">Education Hub</a>
          <a class="pill ghost-pill" href="/search.html">Search</a>
        </div>
      </div>
      <div class="hero-inner">
        <div class="hero-chip"><span class="hero-chip-dot"></span>City Directory</div>
        <div class="hero-text">
          <h1>Browse Cities We Serve</h1>
          <p class="hero-sub">Direct links to city pages grouped by care type and state.</p>
        </div>
      </div>
    </header>
    <main class="page-wrap" style="position:relative;z-index:0;padding-top:32px; padding-bottom:56px;">
      ${sectionHtml('hospice', 'Hospice Care')}
      ${sectionHtml('palliative', 'Palliative Care')}
      ${sectionHtml('home', 'Home Care')}
    </main>
    <footer class="site-footer" style="position:static !important; display:block !important; clear:both !important; width:100% !important; margin-top:32px !important; z-index:1 !important;">
      <div class="footer-inner">
        <div class="footer-brand">Best Hospice and Home Health</div>
        <div class="footer-meta">Contact: contact@besthospice.com • United States</div>
        <div class="footer-links">
          <a href="/privacy.html">Privacy Policy</a>
          <a href="/cookie-policy.html">Cookie Policy</a>
          <a href="/terms.html">Terms of Service</a>
          <a href="/refund-policy.html">Refund & Cancellation Policy</a>
          <a href="/provider-billing.html">Provider Billing</a>
          <a href="/sitemap.html">HTML Sitemap</a>
        </div>
      </div>
    </footer>
  </div>
  <script>
    (() => {
      const toggle = document.querySelector('.menu-toggle');
      const links = document.getElementById('topLinks');
      if (!toggle || !links) return;
      toggle.addEventListener('click', () => {
        const open = links.classList.toggle('open');
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
    })();
  </script>
</body>
</html>`;
    res.send(html);
  } catch (err) {
    console.error('Dynamic cities page failed', err);
    res.status(500).send('Server error');
  }
});

// One hop, not two. This previously redirected to /states/:state, which then
// redirected again to the dynamic page, and Google was seeing a chain.
app.get('/states/:state.html', (req, res) => {
  const code = stateCodeFromName(String(req.params.state || '').replace(/-/g, ' '));
  const qs = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
  if (code) return res.redirect(301, `/hospice-care/${code}${qs}`);
  return res.redirect(301, `/states/${req.params.state}${qs}`);
});

app.get('/states/:state', async (req, res) => {
  // The dynamic /hospice-care/<code> page is the surviving state architecture,
  // so this URL redirects rather than rendering a competing page. Search
  // Console showed the static state pages holding almost no equity while the
  // dynamic ones held it all. Falls through to the old rendering only when the
  // state name cannot be resolved to a code, so nothing 404s.
  const resolvedCode = stateCodeFromName(String(req.params.state || '').replace(/-/g, ' '));
  if (resolvedCode) {
    const qs = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
    return res.redirect(301, `/hospice-care/${resolvedCode}${qs}`);
  }
  try {
    const stateSlug = req.params.state;
    const candidates = stateCandidatesFromSlug(stateSlug);
    const providers = await prisma.provider.findMany({
      where: {
        ...PUBLIC_PROVIDER_WHERE,
        OR: candidates.map((candidate) => ({
          state: { equals: candidate, mode: 'insensitive' }
        }))
      },
      select: { name: true, city: true, state: true, phone: true, website: true, address: true, careType: true },
      orderBy: [{ city: 'asc' }, { name: 'asc' }]
    });
    if (!providers.length) {
      const rawSlug = stateSlug.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
      return res.status(200).send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Hospice & Home Care Providers in ${rawSlug} | Best Hospice</title>
  <meta name="description" content="Best Hospice and Home Health is expanding to ${rawSlug}. Find hospice, palliative care, and home care providers near you. 100% free for families." />
  <link rel="canonical" href="${CANONICAL_DOMAIN}/states/${stateSlug}" />
  <link rel="stylesheet" href="/styles-modern.css" />
  <link rel="stylesheet" href="/styles/main.css" />
  <script src="/abel-chat.js" defer></script>
<link rel="stylesheet" href="/styles/site-theme.css?v=1">
</head>
<body>
  <div class="page-shell">
    <header class="hero">
      <div class="hero-top">
        <div class="brand"><img src="/BestHospiceandHomeHealthNew.png" alt="Best Hospice and Home Health logo" class="brand-logo"></div>
        <button class="menu-toggle" aria-label="Toggle menu" aria-expanded="false"><span></span><span></span><span></span></button>
        <div class="top-links" id="topLinks">
          <a class="pill ghost-pill" href="/">Main Menu</a>
          <a class="pill ghost-pill" href="/locations.html">All Locations</a>
          <a class="pill ghost-pill" href="/search.html">Find Providers</a>
        </div>
      </div>
      <div class="hero-body" style="grid-template-columns:1fr;">
        <div class="hero-text">
          <h1>Hospice and Home Care in ${rawSlug}</h1>
          <p class="tagline">We are actively expanding our provider network to ${rawSlug}. In the meantime, we can still help your family find care.</p>
        </div>
      </div>
    </header>
    <main>
      <section class="card" style="padding:24px; margin-bottom:18px; text-align:center;">
        <h2 style="margin:0 0 10px;">We are growing to ${rawSlug}</h2>
        <p style="margin:0 0 16px; color:#5b6474;">Our team is verifying providers in ${rawSlug} now. Search below to see what is currently available near you, or contact us directly and we will help you find the right care.</p>
        <a href="/search.html" class="button" style="font-size:1rem; padding:12px 28px; margin-right:10px;">Search Providers Near Me</a>
        <a href="/contact.html" class="button ghost-pill" style="font-size:1rem; padding:12px 28px;">Contact Us for Help</a>
      </section>
      <section class="card" style="padding:18px; margin-bottom:18px;">
        <h2 style="margin:0 0 8px;">What Best Hospice and Home Health Does</h2>
        <p style="margin:0 0 10px;">We connect families with participating hospice, palliative care, and home care providers — at no cost to families, with no referral commissions, and no sales pressure.</p>
        <p style="margin:0;">Compare hospices by ZIP or request a call. If no participating provider matches, you can ask Best Hospice to help look for care.</p>
      </section>
      <section class="card" style="padding:18px;">
        <h2 style="margin:0 0 8px;">Need Help Now?</h2>
        <p style="margin:0 0 10px;">Call us at <a href="tel:+12057391592">(205) 739-1592</a> or email <a href="mailto:contact@besthospice.com">contact@besthospice.com</a> and our team will help you find the right care in ${rawSlug}.</p>
        <p style="margin:0;">You can also search <a href="https://www.medicare.gov/care-compare" target="_blank" rel="noopener">Medicare Care Compare</a> for Medicare-certified hospice providers in your area.</p>
      </section>
    </main>
    <footer class="site-footer">
      <div class="footer-inner">
        <div class="footer-brand">Best Hospice and Home Health</div>
        <div class="footer-meta">Contact: contact@besthospice.com &bull; United States</div>
        <div class="footer-links">
          <a href="/privacy.html">Privacy Policy</a>
          <a href="/terms.html">Terms of Service</a>
        </div>
      </div>
    </footer>
  </div>
  <script>
    (() => {
      const toggle = document.querySelector('.menu-toggle');
      const links = document.getElementById('topLinks');
      if (!toggle || !links) return;
      toggle.addEventListener('click', () => {
        const open = links.classList.toggle('open');
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
    })();
  </script>
</body>
</html>`);
    }

    const stateName = normalizeStateLabel(providers[0].state);
    const cityMap = new Map();
    for (const p of providers) {
      const city = String(p.city || '').trim();
      if (!city) continue;
      if (!cityMap.has(city)) cityMap.set(city, []);
      cityMap.get(city).push(p);
    }

    const cityListHtml = Array.from(cityMap.keys())
      .sort((a, b) => a.localeCompare(b))
      .map((city) => `<li><a href="${cityPageUrl(city, stateName)}">${city}, ${stateName}</a></li>`)
      .join('');

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Hospice & Home Care Providers in ${stateName} | Best Hospice</title>
  <meta name="description" content="Find hospice and home care providers across ${stateName}. Browse providers by city. Free for families." />
  <link rel="canonical" href="${CANONICAL_DOMAIN}/states/${slugify(stateName)}" />
  <link rel="stylesheet" href="/styles-modern.css" />
  <script src="/abel-chat.js" defer></script>
<link rel="stylesheet" href="/styles/site-theme.css?v=1">
</head>
<body>
  <div class="page-shell">
    <header class="hero">
      <div class="hero-top">
        <div class="brand"><img src="/BestHospiceandHomeHealthNew.png" alt="Best Hospice and Home Health logo" class="brand-logo"></div>
        <button class="menu-toggle" aria-label="Toggle menu" aria-expanded="false"><span></span><span></span><span></span></button>
        <div class="top-links" id="topLinks">
          <a class="pill ghost-pill" href="/">Main Menu</a>
          <a class="pill ghost-pill" href="/cities.html">Browse Cities</a>
          <a class="pill ghost-pill" href="/search.html">Find Providers</a>
        </div>
      </div>
      <div class="hero-body" style="grid-template-columns:1fr;">
        <div class="hero-text">
          <h1>Hospice and Home Care Providers in ${stateName}</h1>
          <p class="tagline">We currently serve ${providers.length} providers across ${cityMap.size} cities in ${stateName}.</p>
        </div>
      </div>
    </header>
    <main>
      <section class="card" style="padding:18px;">
        <h2 style="margin:0 0 10px;">Cities We Serve in ${stateName}</h2>
        <ul style="margin:0; padding-left:18px; display:grid; gap:6px;">${cityListHtml}</ul>
      </section>
    </main>
  </div>
  <script>
    (() => {
      const toggle = document.querySelector('.menu-toggle');
      const links = document.getElementById('topLinks');
      if (!toggle || !links) return;
      toggle.addEventListener('click', () => {
        const open = links.classList.toggle('open');
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
    })();
  </script>
</body>
</html>`;
    res.send(html);
  } catch (err) {
    console.error('Dynamic state page failed', err);
    res.status(500).send('Server error');
  }
});

// One hop, not two, for the same reason as the state variant.
// Express assigns only the final word to :state. Match the longest suffix first.
function legacyCityParts(params) {
  const parts = (params.city + '-' + params.state).split('-');
  for (let i = 1; i < parts.length; i++) {
    const code = stateCodeFromName(parts.slice(i).join(' '));
    if (code) return { city: parts.slice(0, i).join('-'), code };
  }
  return { city: params.city, code: '' };
}

// Retired Arizona city links may still be bookmarked or linked externally.
app.get(/^\/cities\/hospice-care-([a-z-]+-az)(?:\.html)?\/?$/, (req,res,next) => {
  const slug = req.params[0];
  if (!Object.hasOwn(arizonaCareGuides,slug)) return next();
  return res.redirect(301, '/hospice-care/' + slug + (req.originalUrl.match(/[?].*$/) || [''])[0]);
});

app.get('/cities/:city-:state.html', (req, res) => {
  const { city, code } = legacyCityParts(req.params);
  const { state } = req.params;
  const qs = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
  if (code) return res.redirect(301, `/hospice-care/${slugify(city)}-${code}${qs}`);
  return res.redirect(301, `/cities/${city}-${state}${qs}`);
});

app.get('/cities/:city-:state', async (req, res) => {
  try {
    const { city, code } = legacyCityParts(req.params);
    if (code) return res.redirect(301, '/hospice-care/' + slugify(city) + '-' + code + (req.originalUrl.match(/[?].*$/) || [''])[0]);
    const citySlug = String(req.params.city || '').toLowerCase();
    const stateSlug = String(req.params.state || '').toLowerCase();
    const candidates = stateCandidatesFromSlug(stateSlug);
    const providersByState = await prisma.provider.findMany({
      where: {
        ...PUBLIC_PROVIDER_WHERE,
        OR: candidates.map((candidate) => ({
          state: { equals: candidate, mode: 'insensitive' }
        }))
      },
      orderBy: [{ city: 'asc' }, { name: 'asc' }]
    });
    const providers = providersByState.filter((p) => slugify(p.city) === citySlug);
    if (!providers.length) return res.status(404).send('City not found');

    const legacyCity = providers[0].city;
    const stateCode = String(providers[0].state || '').toLowerCase();
    return res.redirect(301, `/hospice-care/${slugify(legacyCity)}-${stateCode}`);
  } catch (err) {
    console.error('Dynamic city page redirect failed', err);
    res.status(500).send('Server error');
  }
});

// Newsletter unsubscribe (must be before /:issueSlug)
app.get('/newsletter/unsubscribe', async (req, res) => {
  const email = String(req.query.email || '').trim().toLowerCase();
  const token = String(req.query.token || '').trim();
  if (!email || !token) {
    return res.status(400).send('<html><body style="font-family:sans-serif;max-width:480px;margin:60px auto;padding:16px;"><h2>Invalid unsubscribe link</h2><p>This link is missing required parameters. <a href="/">Return home</a></p></body></html>');
  }
  if (!verifyUnsubscribeToken(email, token)) {
    return res.status(400).send('<html><body style="font-family:sans-serif;max-width:480px;margin:60px auto;padding:16px;"><h2>Invalid unsubscribe link</h2><p>This link is not valid or has already been used. <a href="/">Return home</a></p></body></html>');
  }
  try {
    await ensureNewsletterSubscribersTable();
    await prisma.$executeRawUnsafe(`DELETE FROM newsletter_subscribers WHERE email = $1`, email);
    return res.send('<html><body style="font-family:sans-serif;max-width:480px;margin:60px auto;padding:16px;"><h2 style="color:#0f766e;">You\'ve been unsubscribed</h2><p>Your email address has been removed from The Best Hospice Brief. You will not receive any further emails.</p><p><a href="/">Return to BestHospice.com</a></p></body></html>');
  } catch (err) {
    console.error('Unsubscribe failed', err);
    return res.status(500).send('<html><body style="font-family:sans-serif;max-width:480px;margin:60px auto;padding:16px;"><h2>Something went wrong</h2><p>We could not process your unsubscribe request. Please try again or email contact@besthospice.com.</p></body></html>');
  }
});

// Newsletter pages (extensionless routes)
app.get('/reviews', (_req, res) => {
  res.sendFile(path.join(__dirname, 'reviews.html'));
});

app.get('/newsletter', async (_req, res) => {
  // newsletter/index.html is written at send time and wiped on every deploy,
  // so this route 404'd while still being listed in the sitemap. Build the
  // archive from Postgres, and fall back to the subscribe page when there is
  // nothing archived yet rather than returning a 404.
  try {
    await ensureNewsletterIssuesTable(prisma);
    const rows = await prisma.$queryRawUnsafe(
      `SELECT issue_number, slug, subject, preview, sent_at
       FROM newsletter_issues ORDER BY issue_number DESC`
    );
    if (rows.length) {
      const items = rows.map((r) => {
        const when = new Date(r.sent_at).toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' });
        return `<li><a href="/newsletter/${escapeHtml(r.slug)}">Issue #${Number(r.issue_number)} &mdash; ${escapeHtml(r.subject || '')}</a>
                <span class="issue-date">${escapeHtml(when)}</span>
                ${r.preview ? `<p>${escapeHtml(r.preview)}</p>` : ''}</li>`;
      }).join('\n');
      return res.type('html').send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>The Best Hospice and Home Health Brief | Newsletter Archive</title>
<meta name="description" content="Past issues of The Best Hospice and Home Health Brief, covering hospice, palliative and home health care news for families and providers." />
<link rel="canonical" href="${CANONICAL_DOMAIN}/newsletter" />
<meta property="og:url" content="${CANONICAL_DOMAIN}/newsletter">
<meta property="og:title" content="The Best Hospice and Home Health Brief">
<meta property="og:type" content="website">
<meta property="og:description" content="Browse past issues for families and care providers.">
<meta property="og:image" content="${CANONICAL_DOMAIN}/BestHospiceandHomeHealthNew.png">
<link rel="stylesheet" href="/styles/main.css" />
<style>.archive{max-width:760px;margin:40px auto;padding:0 16px}.archive li{margin:0 0 18px;list-style:none}
.issue-date{color:#6b7280;font-size:13px;margin-left:8px}.archive p{color:#4b5563;margin:4px 0 0;font-size:14px}</style>
<link rel="stylesheet" href="/styles/site-theme.css?v=1">
</head><body><div class="archive">
<h1>The Best Hospice and Home Health Brief</h1>
<p>Past issues of our newsletter for families and providers.</p>
<ul>${items}</ul>
<p><a href="/newsletter.html">Subscribe to the newsletter</a></p>
</div></body></html>`);
    }
  } catch (err) {
    console.error('Newsletter archive index failed', err);
  }
  // No issues archived yet: send the subscribe page, which is real content.
  return res.sendFile(path.join(__dirname, 'newsletter.html'));
});
app.get('/newsletter/:issueSlug', async (req, res) => {
  const issueSlug = String(req.params.issueSlug || '').trim().toLowerCase();
  if (!/^[a-z0-9-]+$/.test(issueSlug)) return res.status(404).send('Not found');
  // Postgres is the durable copy; the on-disk file is wiped on every deploy,
  // which is why every "view in browser" link used to 404.
  try {
    await ensureNewsletterIssuesTable(prisma);
    const rows = await prisma.$queryRaw`
      SELECT web_html FROM newsletter_issues WHERE slug = ${issueSlug} LIMIT 1
    `;
    const html = rows?.[0]?.web_html;
    if (html) {
      res.set('Content-Type', 'text/html; charset=utf-8');
      return res.send(html);
    }
  } catch (err) {
    console.error('Newsletter archive lookup failed', err);
  }
  const pagePath = path.join(__dirname, 'newsletter', `${issueSlug}.html`);
  if (!fs.existsSync(pagePath)) return res.status(404).send('Not found');
  return res.sendFile(pagePath);
});

app.get('/', (_req, res) => {
  return res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/BestHospiceSite.html', (_req, res) => {
  return res.redirect(301, '/');
});

const BLOCKED_STATIC_EXTENSIONS = new Set([
  '.env',
  '.csv',
  '.xlsx',
  '.xls',
  '.numbers',
  '.ppt',
  '.pptx',
  '.key',
  '.mov',
  '.mp4',
  '.sql',
  '.db',
  '.sqlite',
  '.sqlite3',
  '.bak',
  '.zip',
  '.tar',
  '.gz'
]);
const BLOCKED_STATIC_BASENAMES = new Set(['.env', '.ds_store', 'readme.md', 'provider-checkout.js', 'provider-executive-report.js', 'provider-portfolio.js', 'family-hospice-search.js', 'admin-demand.js', 'provider-enrollment.js', 'provider-dashboard-access.js', 'provider-quality-work.js']);
// This route only serves the fixed public CSS layers, never a user-supplied path.
let cityCareCss;
app.get('/styles/city-care.bundle.css', (_req, res) => {
  cityCareCss ??= require('./scripts/lib/city-styles').cityStyles();
  res.type('css').set('Cache-Control', 'public, max-age=0, must-revalidate').send(cityCareCss);
});

const rootStatic = express.static(__dirname, {
  dotfiles: 'deny',
  fallthrough: true,
  index: false,
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('.html')) {
      res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
    } else if (filePath.endsWith('.woff2') && path.dirname(filePath) === path.join(__dirname, 'fonts')) {
      // Font names include the upstream version. Change the URL for new versions.
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    } else if (/\.(css|js|png|jpg|jpeg|gif|ico|svg|woff2?|ttf|eot|webp)$/.test(filePath)) {
      res.setHeader('Cache-Control', 'public, max-age=3600, stale-while-revalidate=86400');
    }
  }
});

// Every file in guides/, by slug. Used to resolve extensionless guide URLs
// and to decide which .html URLs are safe to redirect.
const GUIDE_SLUGS = (() => {
  try {
    return new Set(
      fs.readdirSync(path.join(__dirname, 'guides'))
        .filter((n) => n.endsWith('.html'))
        .map((n) => n.slice(0, -5))
    );
  } catch (err) {
    console.warn('guides/ could not be read; extensionless guide URLs disabled.');
    return new Set();
  }
})();

// /guides/x and /guides/x.html were both indexable and both returned 200 with
// the same canonical, so one page's signals were split across two URLs. The
// extensionless form is canonical everywhere else (sitemap, canonical tag), so
// the .html form redirects to it. Registered before the static middleware,
// which would otherwise serve the .html file and never reach this.
app.get('/guides/:slug.html', (req, res, next) => {
  const slug = String(req.params.slug || '');
  if (slug === 'index' || !GUIDE_SLUGS.has(slug)) return next();
  const qs = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
  return res.redirect(301, `/guides/${slug}${qs}`);
});

app.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  let requestPath = '/';
  try {
    requestPath = decodeURIComponent(req.path || '/');
  } catch (_err) {
    return res.status(400).send('Bad request');
  }
  const normalized = path.posix.normalize(requestPath);
  const basename = path.posix.basename(normalized).toLowerCase();
  const ext = path.posix.extname(normalized).toLowerCase();
  if (normalized.includes('/.') || basename.startsWith('.') || BLOCKED_STATIC_BASENAMES.has(basename) || BLOCKED_STATIC_EXTENSIONS.has(ext)) {
    return res.status(404).send('Not found');
  }
  return rootStatic(req, res, next);
});

// Provider auth helper
function requireProviderAuth(req, res, next) {
  const auth = req.headers['authorization'];
  if (!auth || !auth.toLowerCase().startsWith('bearer ')) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const token = auth.slice(7);
  try {
    const payload = jwt.verify(token, PROVIDER_JWT_SECRET);
    req.providerUserId = payload.sub;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

async function getProviderContext(providerUserId) {
  if (!providerUserId) return null;
  const user = await prisma.providerUser.findUnique({
    where: { id: providerUserId },
    include: {
      activeProvider: true,
      links: {
        include: { provider: true }
      }
    }
  });
  if (!user || !user.links || !user.links.length) return null;
  let providerId = user.activeProviderId;
  if (!providerId) {
    providerId = user.links[0].providerId;
    await prisma.providerUser.update({ where: { id: user.id }, data: { activeProviderId: providerId } });
  }
  const provider = user.links.find((l) => l.providerId === providerId)?.provider;
  if (!provider) return null;
  return {
    providerId,
    provider,
    providerUserId: user.id,
    providers: user.links.map((l) => l.provider)
  };
}

// ─── ONE DEFINITION OF "REFERRALS SENT" ──────────────────────────────────────
// Every surface that reports how many referrals Best Hospice sent a provider
// resolves it here, so the number cannot drift into two versions again.
//
// COUNT(DISTINCT leadId), never COUNT(*). A single referral legitimately
// produces TWO LeadNotification rows - the initial send, and the follow-up when
// the family adds details - and there is no unique constraint to prevent more.
// Read-only production validation measured the resulting overstatement at 8.10%
// of provider-lead pairs, affecting 21 of 38 active providers, with the worst
// overstated by 13. Provider Funnel V1 counts distinct pairs, so leaving the raw
// row count here would have put two different "referrals sent" numbers on the
// same provider dashboard.
//
// The caller's where clause has already scoped these rows to ONE provider, so
// leadId alone identifies the provider-lead pair.
//
// Both counts come from ONE fetch of the rows leadsGenerated already required,
// so this reconciliation removes a round trip rather than adding one. Time scope
// is the caller's: this changes what is counted, not which rows are in range.
function countNotifiedPairs(notifications) {
  const sentPairs = new Set();
  const notifiedPairs = new Set();
  for (const n of notifications) {
    notifiedPairs.add(n.leadId);
    // Only a successful send counts as a referral we delivered to the provider.
    if (n.status === 'sent') sentPairs.add(n.leadId);
  }
  return { emailsSent: sentPairs.size, leadsGenerated: notifiedPairs.size };
}

function hashIp(ip) {
  return crypto.createHash('sha256').update(`${IP_SALT}:${ip || ''}`).digest('hex');
}

function buildClientName(first, last) {
  return [first || '', last || ''].filter(Boolean).join(' ').trim() || 'Not provided';
}

function normalizeLeadOutcomeStatus(value) {
  const v = String(value || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (v === 'notfit' || v === 'not_a_fit') return 'not_a_fit';
  if (v === 'noresponse' || v === 'no_response') return 'no_response';
  if (LEAD_OUTCOME_VALUES.includes(v)) return v;
  return '';
}

function leadOutcomeLabel(value) {
  const key = normalizeLeadOutcomeStatus(value) || 'new';
  return LEAD_OUTCOME_LABELS[key] || 'New';
}

function createLeadStatusActionToken({ leadId, providerId, status }) {
  return jwt.sign(
    { type: 'lead_status_action', leadId, providerId, status: normalizeLeadOutcomeStatus(status) || 'new' },
    LEAD_STATUS_SIGNING_SECRET,
    { expiresIn: '30d' }
  );
}

async function upsertLeadOutcomeStatus({ leadId, providerId, nextStatus, changedBy = 'provider' }) {
  const status = normalizeLeadOutcomeStatus(nextStatus);
  if (!status) throw new Error('Invalid lead status');

  const existing = await prisma.leadOutcome.findUnique({
    where: { leadId_providerId: { leadId, providerId } }
  });
  const now = new Date();

  if (!existing) {
    const firstResponseAt = status === 'new' ? null : now;
    const created = await prisma.leadOutcome.create({
      data: {
        id: uuid(),
        leadId,
        providerId,
        status,
        firstResponseAt,
        lastStatusChangedAt: now,
        events: {
          create: {
            id: uuid(),
            fromStatus: null,
            toStatus: status,
            changedBy,
            changedAt: now
          }
        }
      }
    });
    return created;
  }

  if (existing.status === status) return existing;

  const firstResponseAt = existing.firstResponseAt || (status === 'new' ? null : now);
  const updated = await prisma.leadOutcome.update({
    where: { id: existing.id },
    data: {
      status,
      firstResponseAt,
      lastStatusChangedAt: now,
      events: {
        create: {
          id: uuid(),
          fromStatus: existing.status,
          toStatus: status,
          changedBy,
          changedAt: now
        }
      }
    }
  });
  return updated;
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function uniqueEmails(items) {
  const out = [];
  const seen = new Set();
  for (const raw of items || []) {
    const email = String(raw || '').trim();
    if (!email) continue;
    const key = email.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(email);
  }
  return out;
}

function normalizeCityState(value) {
  return String(value || '').trim();
}

function generateCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

async function isEmailVerifiedForBlog(email, city, state) {
  const normEmail = normalizeEmail(email);
  const normCity = normalizeCityState(city);
  const normState = normalizeCityState(state);
  if (!normEmail || !normCity || !normState) return false;
  const since = new Date(Date.now() - BLOG_VERIFICATION_WINDOW_MS);
  const record = await prisma.blogEmailVerification.findFirst({
    where: {
      email: normEmail,
      city: normCity,
      state: normState,
      verifiedAt: { gte: since }
    },
    orderBy: { verifiedAt: 'desc' }
  });
  return Boolean(record);
}

async function claimNotificationJobs(limit = 10) {
  const now = new Date();
  const expiredLock = new Date(now.getTime() - JOB_LOCK_TIMEOUT_MS);
  const candidates = await prisma.notificationJob.findMany({
    where: {
      status: 'pending',
      runAt: { lte: now },
      OR: [{ lockedAt: null }, { lockedAt: { lt: expiredLock } }]
    },
    orderBy: { runAt: 'asc' },
    take: limit
  });
  if (!candidates.length) return [];
  const ids = candidates.map((c) => c.id);
  await prisma.notificationJob.updateMany({
    where: { id: { in: ids }, status: 'pending' },
    data: { status: 'processing', lockedAt: now }
  });
  return prisma.notificationJob.findMany({
    where: { id: { in: ids }, status: 'processing', lockedAt: now }
  });
}

async function processNotificationJob(job) {
  const payload = job.payload || {};
  const isStatusNudge = String(payload.jobType || '').toLowerCase() === 'lead_status_nudge';
  if (isStatusNudge && !LEAD_STATUS_NUDGE_ENABLED) {
    await prisma.notificationJob.update({
      where: { id: job.id },
      data: { status: 'skipped', lastError: 'Lead follow-up nudges are paused' }
    });
    return;
  }
  const providerEmail = payload.providerEmail;
  const providerEmails = uniqueEmails(
    Array.isArray(payload.providerEmails)
      ? payload.providerEmails
      : (providerEmail ? [providerEmail] : [])
  );
  const providerPhone = payload.providerPhone;
  let emailResult = { status: 'failed', error: 'Missing provider email' };

  if (isStatusNudge) {
    if (!providerEmails.length) {
      emailResult = { status: 'failed', error: 'Missing provider email' };
    } else {
      try {
        const statusLinks = LEAD_OUTCOME_VALUES.filter((s) => s !== 'new').map((status) => ({
          status,
          label: leadOutcomeLabel(status),
          url: `${CANONICAL_DOMAIN}/api/provider/lead-status/quick?token=${encodeURIComponent(
            createLeadStatusActionToken({ leadId: job.leadId, providerId: job.providerId, status })
          )}`
        }));
        const nudgeResults = await sendLeadStatusNudgeEmail({
          providers: [{ id: job.providerId, emails: providerEmails }],
          lead: {
            zip: payload.clientZip,
            timeline: payload.timeline,
            clientEmail: payload.clientEmail,
            clientPhone: payload.clientPhone
          },
          statusLinks
        });
        const sent = (nudgeResults || []).find((r) => r.status === 'sent');
        emailResult = sent || (nudgeResults || [])[0] || { status: 'failed', error: 'No result from nudge email send' };
      } catch (err) {
        console.error('Lead status nudge send failed', err);
        emailResult = { status: 'failed', error: err.message || 'nudge send failed' };
      }
    }

    if (emailResult.status === 'sent') {
      await prisma.notificationJob.update({
        where: { id: job.id },
        data: { status: 'sent', lastError: null }
      });
      return;
    }

    const nextAttempts = (job.attempts || 0) + 1;
    const permanentFailure = Boolean(emailResult?.permanentFailure);
    if (!permanentFailure && nextAttempts < JOB_MAX_ATTEMPTS) {
      await prisma.notificationJob.update({
        where: { id: job.id },
        data: {
          status: 'pending',
          attempts: nextAttempts,
          lastError: emailResult.error || 'send failed',
          lockedAt: null,
          runAt: new Date(Date.now() + JOB_RETRY_DELAY_MS)
        }
      });
    } else {
      await prisma.notificationJob.update({
        where: { id: job.id },
        data: {
          status: 'failed',
          attempts: nextAttempts,
          lastError: emailResult.error || 'send failed'
        }
      });
    }
    return;
  }

  if (providerEmails.length) {
    try {
      const results = await sendProviderNotifications({
        notificationType: payload.notificationType || 'initial',
        clientZip: payload.clientZip,
        timeline: payload.timeline,
        providerCount: payload.providerCount,
        requestSubmittedBy: payload.requestSubmittedBy,
        careDaysAndTimes: payload.careDaysAndTimes,
        services: payload.services,
        funding: payload.funding,
        otherDetails: payload.otherDetails,
        clientEmail: payload.clientEmail,
        clientPhone: payload.clientPhone,
        clientName: payload.clientName,
        whoNeedsCare: payload.whoNeedsCare,
        careType: payload.careType,
        additionalNotes: payload.additionalNotes,
        providers: [{ id: job.providerId, email: providerEmails[0], emails: providerEmails }],
        nearbyProviders: [{ id: job.providerId, email: providerEmails[0] }]
      });
      const sent = (results || []).find((r) => r.status === 'sent');
      if (sent) {
        emailResult = sent;
      } else {
        const firstFailure = (results || [])[0];
        emailResult = firstFailure || { status: 'failed', error: 'SendGrid returned no result' };
      }
    } catch (err) {
      console.error('Email notification failed', err);
      emailResult = { status: 'failed', error: err.message || 'send failed' };
    }
  }

  if (smsEnabled() && providerPhone) {
    const smsBody = [
      `Best Hospice and Home Health lead (ZIP ${payload.clientZip})`,
      `Submitted by: ${payload.requestSubmittedBy}`,
      `Care: ${payload.careDaysAndTimes}`,
      `Funding: ${payload.funding || 'Not specified'}`,
      `Contact: ${payload.clientName}, ${payload.clientEmail}, ${payload.clientPhone}`,
      `Please reach out promptly.`
    ].join('\n');
    try {
      await sendProviderSms(providerPhone, smsBody);
    } catch (err) {
      console.error('SMS send failed for', providerPhone, err);
    }
  }

  if (emailResult && emailResult.email) {
    const status = emailResult.status === 'sent' ? 'sent' : 'failed';
    await prisma.leadNotification.create({
      data: {
        id: uuid(),
        leadId: job.leadId,
        providerId: job.providerId,
        status,
        sendgridMessageId: emailResult.messageId || null,
        errorMessage: emailResult.error || null,
        sentAt: status === 'sent' ? new Date() : null
      }
    });
    if (status === 'sent') {
      if ((payload.notificationType || 'initial') !== 'details') {
        await prisma.provider.update({
          where: { id: job.providerId },
          data: { leadCount: { increment: 1 } }
        });
      }
    }
  }

  if (emailResult.status === 'sent') {
    await prisma.notificationJob.update({
      where: { id: job.id },
      data: { status: 'sent', lastError: null }
    });
    return;
  }

  const nextAttempts = (job.attempts || 0) + 1;
  // Do not retry lead notifications automatically; duplicate retries confuse providers
  // and can spam the same lead. Mark failed once and surface the error in admin.
  await prisma.notificationJob.update({
    where: { id: job.id },
    data: {
      status: 'failed',
      attempts: nextAttempts,
      lastError: emailResult.error || 'send failed'
    }
  });
}

let jobWorkerRunning = false;
async function runNotificationWorker() {
  if (jobWorkerRunning) return;
  jobWorkerRunning = true;
  try {
    const jobs = await claimNotificationJobs(25);
    for (const job of jobs) {
      await processNotificationJob(job);
    }
  } catch (err) {
    console.error('Notification worker error', err);
  } finally {
    jobWorkerRunning = false;
  }
}

setInterval(() => {
  runNotificationWorker().catch(() => {});
}, JOB_POLL_MS);

async function rateLimit(req, res, next) {
  try {
    const requestIp = req.ip || '';
    if (requestIp && AUTH_RATE_LIMIT_BYPASS_IPS.has(requestIp)) return next();
    const ipHash = hashIp(requestIp);
    const cutoff = new Date(Date.now() - RATE_LIMIT_WINDOW_MS);
    const count = await prisma.rateLimitEvent.count({
      where: {
        ipHash,
        createdAt: { gte: cutoff }
      }
    });
    if (count >= RATE_LIMIT_PER_WINDOW) {
      return res.status(429).json({ error: 'Too many submissions. Please try again later.' });
    }
    await prisma.rateLimitEvent.create({ data: { id: uuid(), ipHash } });
    next();
  } catch (err) {
    console.error('Rate limit check failed', err);
    res.status(500).json({ error: 'Server error' });
  }
}

async function authRateLimit(req, res, next) {
  try {
    const requestIp = String(req.ip || '').trim();
    if (requestIp && AUTH_RATE_LIMIT_BYPASS_IPS.has(requestIp)) {
      return next();
    }
    const ipHash = hashIp(`auth:${req.ip || ''}`);
    const cutoff = new Date(Date.now() - AUTH_RATE_LIMIT_WINDOW_MS);
    const count = await prisma.rateLimitEvent.count({
      where: {
        ipHash,
        createdAt: { gte: cutoff }
      }
    });
    if (count >= AUTH_RATE_LIMIT_PER_WINDOW) {
      return res.status(429).json({ error: 'Too many authentication attempts. Please try again later.' });
    }
    await prisma.rateLimitEvent.create({ data: { id: uuid(), ipHash } });
    next();
  } catch (err) {
    console.error('Auth rate limit check failed', err);
    res.status(500).json({ error: 'Server error' });
  }
}

async function getAdminFailedLoginCount(req) {
  const requestIp = String(req.ip || '').trim();
  if (requestIp && AUTH_RATE_LIMIT_BYPASS_IPS.has(requestIp)) {
    return 0;
  }
  const ipHash = hashIp(`admin-auth-fail:${requestIp}`);
  const cutoff = new Date(Date.now() - ADMIN_LOGIN_FAILED_WINDOW_MS);
  return prisma.rateLimitEvent.count({
    where: {
      ipHash,
      createdAt: { gte: cutoff }
    }
  });
}

async function recordAdminFailedLogin(req) {
  const requestIp = String(req.ip || '').trim();
  if (requestIp && AUTH_RATE_LIMIT_BYPASS_IPS.has(requestIp)) {
    return;
  }
  const ipHash = hashIp(`admin-auth-fail:${requestIp}`);
  await prisma.rateLimitEvent.create({ data: { id: uuid(), ipHash } });
}

async function verifyTurnstile(token, ip) {
  if (TURNSTILE_BYPASS) return { success: true, bypass: true };
  if (!TURNSTILE_SECRET_KEY) return { success: false, error: 'Missing TURNSTILE_SECRET_KEY' };
  if (!token) return { success: false, error: 'Missing captcha token' };
  const form = new URLSearchParams();
  form.append('secret', TURNSTILE_SECRET_KEY);
  form.append('response', token);
  if (ip) form.append('remoteip', ip);
  try {
    const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString()
    });
    if (!resp.ok) return { success: false, error: 'Turnstile verify request failed' };
    const data = await resp.json();
    return data;
  } catch (err) {
    console.error('Turnstile verify failed', err);
    return { success: false, error: 'Turnstile verify exception' };
  }
}

async function geocodeAddress(addressString) {
  const headers = { 'Accept-Language': 'en', 'User-Agent': 'BestHospice/1.0 (admin@besthospice.com)' };
  const queries = [
    {
      url: `https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(addressString)}&limit=1`,
      parse: async (resp) => {
        const data = await resp.json();
        if (Array.isArray(data) && data.length) {
          return { lat: Number(data[0].lat), lon: Number(data[0].lon) };
        }
        return null;
      }
    },
    {
      url: `https://photon.komoot.io/api/?q=${encodeURIComponent(addressString)}&limit=1`,
      parse: async (resp) => {
        const data = await resp.json();
        if (data && Array.isArray(data.features) && data.features.length) {
          const coords = data.features[0]?.geometry?.coordinates;
          if (Array.isArray(coords) && coords.length >= 2) {
            return { lon: Number(coords[0]), lat: Number(coords[1]) };
          }
        }
        return null;
      }
    }
  ];

  for (const q of queries) {
    try {
      const response = await fetch(q.url, { headers });
      if (!response.ok) continue;
      const result = await q.parse(response);
      if (result && !Number.isNaN(result.lat) && !Number.isNaN(result.lon)) {
        return result;
      }
    } catch (err) {
      console.error('Geocode provider failed', err);
      continue;
    }
  }
  return null;
}

async function logAdminAction(adminIdentifier, action, targetId, metadata, ipHash) {
  try {
    await prisma.adminAuditLog.create({
      data: {
        id: uuid(),
        adminIdentifier,
        action,
        targetType: 'provider',
        targetId,
        metadataJson: metadata ? JSON.stringify(metadata) : null,
        ipHash: ipHash || null
      }
    });
  } catch (err) {
    console.error('Audit log failed', err);
  }
}

// ---------- SEO helper functions ----------
const CANONICAL_DOMAIN = process.env.DOMAIN || 'https://www.besthospice.com';
const CANONICAL_URL = new URL(CANONICAL_DOMAIN);
const CANONICAL_HOST = CANONICAL_URL.host;
const CANONICAL_PROTOCOL = CANONICAL_URL.protocol.replace(':', '');

function providerSlug(provider) {
  return `${slugify(provider.name || 'provider')}-${(provider.id || '').slice(0, 8)}`;
}

// serviceConfig fields can contain the same placeholder more than once
// (hospice-care.localNotes has {stateName} twice, .direct has {cityState} twice).
// String.replace with a string pattern only substitutes the first occurrence,
// which is how {stateName} and {cityState} reached production. This replaces
// every occurrence, and leaves an unknown placeholder intact so the SEO
// template test fails loudly rather than shipping empty prose.
function fillTemplate(text, vars) {
  return String(text == null ? '' : text).replace(
    /\{(stateName|cityState|city|state)\}/g,
    (match, key) => (vars && vars[key] != null && String(vars[key]).length ? String(vars[key]) : match)
  );
}

// Prefer the spelling stored on the provider record. Naive title-casing would
// mangle McLean, LaGrange, Winston-Salem and St. Louis, so a slug is only
// capitalised as a last resort when no provider supplies the real name.
function cityDisplayName(slugCity, providers = []) {
  const fromData = (providers || []).map((p) => p && p.city).find(Boolean);
  if (fromData) return String(fromData).trim();
  return String(slugCity || '')
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

// Location metadata must describe what the page actually contains. Every
// location title previously claimed "Verified Providers" and every description
// promised "Compare local options", regardless of how many providers were
// listed - 138 of 177 pages could not keep that promise, and 6 listed none at
// all.
//
// "Verified" is also dropped entirely. There is no provider verification field
// or process in the data model; planTier defaults to the string "verified",
// which is the name of the Partner subscription tier, not a credential. Claiming
// it in a search snippet implies vetting that does not exist.
// How each service may describe its own funding. Hospice is a Medicare Part A
// benefit, so Medicare framing is accurate there. Non-medical home care is
// generally not a Medicare benefit at all - it is usually private-pay or
// funded through Medicaid long-term services - so promising "Medicare hospice
// coverage" on a home-care page is both wrong and the exact conflation between
// non-medical home care and Medicare-certified home health we must avoid.
const LOCATION_COVERAGE_COPY = {
  'hospice-care': {
    zeroTitle: 'Medicare Coverage & Local Guidance',
    zeroDesc: 'including Medicare coverage, eligibility, and how to arrange care locally',
    oneTitle: 'Local Provider & Medicare Guidance',
    oneDesc: 'including a local provider, Medicare coverage, eligibility, and care guidance',
    manyDesc: 'learn how Medicare hospice coverage works, and understand local care options'
  },
  'home-care': {
    zeroTitle: 'Costs, Coverage & Local Guidance',
    zeroDesc: 'including what it covers, how families typically pay for it, and how to arrange care locally',
    oneTitle: 'Local Provider, Costs & Coverage',
    oneDesc: 'including a local provider, what home care covers, and how families typically pay for it',
    manyDesc: 'learn how non-medical home care differs from Medicare-certified home health, and how families typically pay for it'
  },
  'palliative-care': {
    zeroTitle: 'Coverage & Local Guidance',
    zeroDesc: 'including what it covers, who qualifies, and how to arrange care locally',
    oneTitle: 'Local Provider, Coverage & Guidance',
    oneDesc: 'including a local provider, what palliative care covers, and who qualifies',
    manyDesc: 'learn how palliative care coverage works, and understand local care options'
  }
};

function locationMetadata({ serviceName, placeLabel, providerCount, scope, serviceKey, placeSlug }) {
  const n = Number(providerCount) || 0;

  // Where CMS market data is on the page, lead with the number of certified
  // hospices in the market. "Medicare Coverage & Local Guidance" was accurate
  // but answered a question nobody searching "hospice care in <city>" is
  // asking, and at 66 characters it truncated in results anyway. Only applies
  // to places that actually render the CMS section, so no page claims a number
  // it does not show.
  const cms = placeSlug ? (cmsLocationSummary.places || {})[`${serviceKey}/${placeSlug}`] : null;
  if (cms && cms.cohortSize > 0) {
    const place = String(placeLabel || '');
    const across = scope === 'state' ? 'in' : 'serve';
    return {
      title: `${serviceName} in ${place}: Compare ${cms.cohortSize} Hospices`,
      // Kept under ~155 characters so it is not truncated in results.
      description: `${cms.cohortSize} Medicare-certified hospices ${across} ${place}`
        + `${cms.ratedCount ? `, ${cms.ratedCount} with family-survey ratings` : ''}`
        + `. Compare quality measures against state and national averages.`
    };
  }

  const service = String(serviceName || 'Care');
  const lower = service.toLowerCase();
  const place = String(placeLabel || '');
  const across = scope === 'state' ? 'across' : 'in';
  const copy = LOCATION_COVERAGE_COPY[serviceKey] || LOCATION_COVERAGE_COPY['hospice-care'];

  if (n === 0) {
    // Nothing to compare or list. Offer only what the page really has.
    return {
      title: `${service} in ${place} | ${copy.zeroTitle}`,
      description: `Learn about ${lower} ${across} ${place}, ${copy.zeroDesc}.`
    };
  }
  if (n === 1) {
    return {
      title: `${service} in ${place} | ${copy.oneTitle}`,
      description: `Explore ${lower} ${across} ${place}, ${copy.oneDesc}.`
    };
  }
  return {
    title: `${service} in ${place} | Compare ${n} Local Providers`,
    description: `Compare ${n} ${lower} providers serving ${place}, ${copy.manyDesc}.`
  };
}

function cityStateString(city, state) {
  const stateName = stateNameMap[(state || '').toLowerCase()] || (state || '').toUpperCase();
  return [city, stateName].filter(Boolean).join(', ');
}

// PUBLIC-ONLY by contract: every caller feeds a sitemap or a public page. Admin
// and dashboard code queries Provider directly rather than widening this, so
// internal accounts stay reachable to their own operators.
async function fetchAllProviders() {
  const providers = await prisma.provider.findMany({
    where: PUBLIC_PROVIDER_WHERE,
    select: {
      id: true,
      name: true,
      address: true,
      city: true,
      state: true,
      zip: true,
      phone: true,
      website: true,
      email: true,
      featured: true,
      careType: true,
      createdAt: true,
      updatedAt: true
    }
  });
  return providers.map(normalizeProviderCitySpelling);
}

// careType is required for the service pages: a /hospice-care/ page must not
// list a home-care agency. Pass null only where every care type is wanted.
//
// This is deliberately stricter than lead distribution: /api/notify is
// cross-service on purpose, because families often pick the wrong care level.
// See docs/directory-vs-referral.md before "fixing" either one to match.
async function providersByLocation(city, state, careType) {
  const legacyCity = city.replace(/\bTucson\b/i, 'Tuscon');
  const results = await prisma.provider.findMany({
    where: {
      ...PUBLIC_PROVIDER_WHERE,
      OR: [
        { city: { equals: city, mode: 'insensitive' } },
        { city: { equals: legacyCity, mode: 'insensitive' } }
      ],
      state: { equals: state, mode: 'insensitive' },
      ...(careType ? { careType: normalizeCareType(careType) } : {})
    },
  });
  return results.map(normalizeProviderCitySpelling).sort(byName);
}

function renderBreadcrumbList(items) {
  return {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: items.map((item, idx) => ({
      '@type': 'ListItem',
      position: idx + 1,
      name: item.name,
      item: item.url
    }))
  };
}

function renderFAQSchema(faqs) {
  return {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: faqs.map(([q, a]) => ({
      '@type': 'Question',
      name: q,
      acceptedAnswer: { '@type': 'Answer', text: a }
    }))
  };
}

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderSimpleFaqItems(faqs = []) {
  if (!Array.isArray(faqs) || !faqs.length) return '<p class="text-muted">No FAQs available right now.</p>';
  return `
    <div class="faq-simple-list">
      ${faqs
        .map(
          ([q, a]) => `
        <article class="faq-simple-item">
          <h3>${escapeHtml(q)}</h3>
          <p>${escapeHtml(a)}</p>
        </article>
      `
        )
        .join('')}
    </div>
  `;
}

function renderProviderSchema(provider) {
  // Defense in depth. Internal accounts are already excluded from every
  // collection that feeds structured data, but a future caller must not be able
  // to publish schema.org markup claiming an internal record is a real business.
  if (isInternalProvider(provider)) return null;
  return {
    '@context': 'https://schema.org',
    '@type': 'MedicalOrganization',
    name: provider.name,
    url: `${CANONICAL_DOMAIN}/provider/${providerSlug(provider)}`,
    address: provider.address,
    telephone: provider.phone || undefined,
    areaServed: provider.state || undefined
  };
}

function nearbyCityLinks(city, state) {
  if (!city || !state) return [];
  const cityName = slugify(city);
  const stateCode = state.toLowerCase();
  return [
    { name: `More providers in ${state.toUpperCase()}`, url: `${CANONICAL_DOMAIN}/hospice-care/${state.toLowerCase()}` },
    { name: `Palliative care in ${city}, ${state.toUpperCase()}`, url: `${CANONICAL_DOMAIN}/palliative-care/${slugify(city)}-${state.toLowerCase()}` },
    { name: `Home care in ${city}, ${state.toUpperCase()}`, url: `${CANONICAL_DOMAIN}/home-care/${cityName}-${stateCode}` },
    { name: `Browse cities in ${state.toUpperCase()}`, url: `${CANONICAL_DOMAIN}/cities.html` }
  ];
}

// Precomputed CMS market summaries, one entry per deliberately enabled place.
// Generated by scripts/cms-build-location-data.js from the normalized CMS
// artifact, which is ~6 MB and gitignored; only the numbers a page renders are
// committed here. A missing file or missing place simply means no CMS section.
let cmsLocationSummary = { places: {} };
try {
  cmsLocationSummary = JSON.parse(fs.readFileSync(path.join(__dirname, 'data', 'cms-location-summary.json'), 'utf8'));
} catch (err) {
  console.warn('CMS location summary not loaded; location pages render without it.');
}

// CMS writes facility names in block capitals.
const cmsName = (s) => String(s == null ? '' : s).toLowerCase()
  // Capitalise word starts but not the letter after an apostrophe, so
  // "PEPPI'S HOUSE" becomes "Peppi's House" rather than "Peppi'S House".
  .replace(/(^|[^a-z'])([a-z])/g, (m, pre, c) => pre + c.toUpperCase())
  .replace(/\b(Llc|Inc|Lp|Pllc)\b/g, (m) => m.toUpperCase());

// A CMS listing is a public data fact, never a commercial relationship. This
// renders in its own section, separate from the participating-provider list,
// and gives CMS records no contact link and no provider-page link.
function renderCmsLocationSection(serviceKey, placeSlug, inlineRequest = false) {
  const d = (cmsLocationSummary.places || {})[`${serviceKey}/${placeSlug}`];
  if (!d) return '';
  const n = d.cohortSize;
  const cell = (v, unit) => (v == null ? '&mdash;' : `${v}${unit}`);
  // Care Index is a 0-10 score; render one decimal so 9 and 9.5 line up.
  const score = (v) => (v == null ? '&mdash;' : Number(v).toFixed(1));
  const ownRows = d.ownership.map((o) =>
    `<tr><td>${escapeHtml(o.type === '-' ? 'Unavailable' : o.type)}</td><td data-label="Hospices" style="text-align:right;white-space:nowrap;">${o.n}</td><td data-label="Share" style="text-align:right;white-space:nowrap;">${Math.round((o.n / n) * 100)}%</td></tr>`).join('');
  const ratedRows = d.topRated.map((h) => `
              <tr>
                <td>${escapeHtml(cmsName(h.name))}<div class="text-small">${escapeHtml(cmsName(h.city))}, ${escapeHtml(h.state)}${h.ownership ? ' &middot; ' + escapeHtml(h.ownership) : ''}</div></td>
                <td data-label="Family survey" style="text-align:right;white-space:nowrap;">${h.star}/5</td>
                <td data-label="Would recommend" style="text-align:right;white-space:nowrap;">${cell(h.recommend, '%')}</td>
                <td data-label="Care Index (0 to 10)" style="text-align:right;white-space:nowrap;">${score(h.hci)}</td>
              </tr>`).join('');
  const levels = d.routineHomeCareOnly
    ? `<p><strong>Levels of care.</strong> ${d.routineHomeCareOnly} of the ${d.levelsReported} hospices that reported levels of care provided <em>only</em> routine home care during the measure period &mdash; meaning no continuous home care during a crisis and no general inpatient care. Ask any hospice which levels of care they actually staff.</p>`
    : '<p>Ask which levels of care the hospice can provide at the care address today.</p>';
  const azReport = cmsLocationSummary.arizona;
  const agencyBlock = azReport && d.agencies?.length ? `
            <h3 id="agency-scores">Compare hospice providers in ${escapeHtml(d.label)}</h3>
            <p>${d.recommendations} of these ${n} hospices have a published recommendation percentage. ${d.extraRecommendations ? `${d.extraRecommendations} of those have no published star rating. Check the recommendation column even if the stars are missing.` : ''}</p>
            <p>“Recommend” is the share of surveyed caregivers who would definitely recommend the hospice. The Care Index combines ten measures of care. “Visits” shows the share of eligible patients visited by a registered nurse or medical social worker on at least two of their last three days.</p>
            <p class="text-small">CMS release ${escapeHtml(azReport.release)}. Care Index ${escapeHtml(azReport.periods.hciOverall)}. Visits ${escapeHtml(azReport.periods.visitsLastDays)}. Recommendations ${escapeHtml(azReport.periods.wouldRecommend)}. Family stars ${escapeHtml(azReport.periods.starRating)}.</p>
            <div class="az-pair" hidden>
              <h4>Compare two hospices</h4>
              <p>Choose two names to compare their Medicare results. Your choices stay on this page and do not send a request.</p>
              <div class="az-pair-fields">
                <label>First hospice<select autocomplete="off"><option value="">Choose a hospice</option></select></label>
                <label>Second hospice<select autocomplete="off"><option value="">Choose a hospice</option></select></label>
              </div>
              <div role="status" aria-live="polite" data-pair-status></div>
              <div data-pair-result></div>
            </div>
            <details class="az-agencies"${n <= 8 ? ' open' : ''}>
            <summary>Compare all ${n} hospices by name</summary>
            <p>Listed alphabetically. Office location does not guarantee service at your address, current availability or participation in Best Hospice.</p>
            <div data-az-find hidden>
              <label>Find a hospice or office city<input type="search" autocomplete="off" placeholder="Name or city"></label>
              <span role="status" aria-live="polite"></span>
            </div>
            <div style="overflow-x:auto" tabindex="0" role="region" aria-label="Hospice quality measures by agency">
              <table class="compare-table agency-comparison">
                <thead><tr><th scope="col">Hospice and office city</th><th scope="col">Care Index (0 to 10)</th><th scope="col">Visits in the last days of life</th><th scope="col">Family stars (out of 5)</th><th scope="col">Recommend</th></tr></thead>
                <tbody>${d.agencies.map(h => `<tr>
                  <th scope="row">${escapeHtml(cmsName(h.name))}<div class="text-small">${escapeHtml(cmsName(h.city))}, ${escapeHtml(d.state)}</div></th>
                  <td data-label="Care Index (0 to 10)">${h.hci == null ? 'Unavailable' : score(h.hci)}</td>
                  <td data-label="Visits in final days">${h.visits == null ? 'Unavailable' : cell(h.visits, '%')}</td>
                  <td data-label="Family stars (out of 5)">${h.star == null ? 'Unavailable' : Number(h.star)}</td>
                  <td data-label="Recommend">${h.recommend == null ? 'Unavailable' : cell(h.recommend, '%')}</td>
                </tr>`).join('')}</tbody>
              </table>
            </div>
            </details>
            <p><a href="${inlineRequest ? '#search-form' : '/search.html?care=hospice#search-form'}">Request a free callback from matching providers</a>. The list above is for comparison. A search here does not select a hospice or send anyone your information.</p>
            <p class="text-small">An unavailable score means Medicare did not publish a value for this measure. You can still ask the team for a typical visit schedule and a plan for urgent calls.</p>` : '';
  const ratedBlock = d.topRated.length ? `
            <h3>Family survey results in ${escapeHtml(d.label)}</h3>
            <div class="callout"><strong>Public Medicare comparison.</strong> Inclusion here does not establish participation in Best Hospice or current availability.</div>
            <div style="overflow-x:auto;-webkit-overflow-scrolling:touch;width:100%;max-width:100%;"><table class="compare-table">
              <thead><tr><th>Hospice (Medicare data)</th><th style="text-align:right;white-space:nowrap;">Survey</th><th style="text-align:right;white-space:nowrap;">Would recommend</th><th style="text-align:right;white-space:nowrap;">Care Index</th></tr></thead>
              <tbody>${ratedRows}</tbody>
            </table></div>
            <p class="text-small">Showing ${Math.min(8, d.topRated.length)} of the ${d.ratedCount} hospices with a published survey rating, those based in ${escapeHtml(d.label)} first.${n - d.ratedCount > 0 ? ` The other ${n - d.ratedCount} have no published rating, usually because too few families were surveyed to report it &mdash; a missing rating is not a bad rating.` : ''}</p>` : '';
  return `
          <section class="content-section" id="medicare-comparison">
            <h2>${d.state === 'AZ' && d.scope === 'city' ? 'Compare hospice care in' : 'The hospice market in'} ${escapeHtml(d.label)}</h2>
            <p><strong>${n} Medicare-certified hospices</strong> ${d.scope === 'state' ? `operate in ${escapeHtml(d.label)}` : (d.serviceZip ? `reported serving ZIP ${escapeHtml(d.serviceZip)}` : `are included in this comparison. ${d.basedHere} have a ${escapeHtml(d.label)} address. The rest reported serving at least one ZIP with a hospice office in the city`)}. ${d.ratedCount} have a published family-experience survey result.</p>
            ${agencyBlock}
            ${levels}
            <h3>How ${escapeHtml(d.label)} compares</h3>
            <div style="overflow-x:auto;-webkit-overflow-scrolling:touch;width:100%;max-width:100%;"><table class="compare-table">
              <thead><tr><th>Measure</th><th style="text-align:right;white-space:nowrap;">${escapeHtml(d.label)}</th><th style="text-align:right;white-space:nowrap;">${escapeHtml(d.state)} average</th><th style="text-align:right;white-space:nowrap;">U.S. average</th></tr></thead>
              <tbody>
                <tr><td>Hospice Care Index (0&ndash;10, higher is better)<div class="text-small">Medicare composite of ten care indicators</div></td><td data-label="${escapeHtml(d.label)}" style="text-align:right;white-space:nowrap;">${score(d.hciLocal)}</td><td data-label="${escapeHtml(d.state)} average" style="text-align:right;white-space:nowrap;">${score(d.hciState)}</td><td data-label="U.S. average" style="text-align:right;white-space:nowrap;">${score(d.hciNational)}</td></tr>
                <tr><td>Visits in the last days of life<div class="text-small">Share of patients visited by a nurse or social worker in their final days</div></td><td data-label="${escapeHtml(d.label)}" style="text-align:right;white-space:nowrap;">${cell(d.vldLocal, '%')}</td><td data-label="${escapeHtml(d.state)} average" style="text-align:right;white-space:nowrap;">${cell(d.vldState, '%')}</td><td data-label="U.S. average" style="text-align:right;white-space:nowrap;">${cell(d.vldNational, '%')}</td></tr>
              </tbody>
            </table></div>
            <p class="text-small">Local figures are the average across the hospices in this comparison. ${d.hciCount} have a published Care Index score and ${d.vldCount} a published visits measure.</p>
            ${d.state === 'AZ' && d.scope === 'city' ? `
            <h3>What to ask about visits at home</h3>
            <p>The <a href="https://www.cms.gov/medicare/quality/hospice/current-measures">Medicare visits measure</a> counts eligible patients who received an in-person visit from a registered nurse or medical social worker on at least two of their last three days. It cannot predict your family’s schedule.</p>
            <p>Ask each team, “If things change on a Friday evening, who will call us back, and when could someone come to our home in ${escapeHtml(d.label.split(',')[0])}?” Write down the answers alongside the scores.</p>` : ''}
            <h3>Ownership</h3>
            <div style="overflow-x:auto;-webkit-overflow-scrolling:touch;width:100%;max-width:100%;"><table class="compare-table">
              <thead><tr><th>Ownership type</th><th style="text-align:right;white-space:nowrap;">Hospices</th><th style="text-align:right;white-space:nowrap;">Share</th></tr></thead>
              <tbody>${ownRows}</tbody>
            </table></div>
            <p class="text-small">Ownership is self-reported to Medicare. It is not a quality measure, but families often want to know it.</p>
            ${agencyBlock ? '' : ratedBlock}
            <p class="text-small">Source: <a href="https://data.cms.gov/provider-data" rel="nofollow noopener" target="_blank">CMS Provider Data Catalog</a> hospice datasets, Care Index period ${escapeHtml(d.measurePeriod || cmsLocationSummary.measurePeriod || '')}. Medicare refreshes these quarterly, and the measures describe past reporting periods rather than current care. Best Hospice and Home Health is an independent directory and is not affiliated with Medicare, CMS, or any U.S. government agency.</p>
          </section>`;
}

// One limit for both the visible list and the JSON-LD, so structured data can
// never advertise a different number of providers than the page shows. These
// previously diverged: state pages listed 20 but declared 10, and the schema
// was built from the un-normalized array so it carried the legacy "Tuscon"
// spelling while the visible card said "Tucson".
const LOCATION_PROVIDER_DISPLAY_LIMIT = 20;

// Enrich the displayed slice only. No CMS writes or changes to care routing.
async function publicDirectoryRows(providers) {
  const visible = providers.slice(0, LOCATION_PROVIDER_DISPLAY_LIMIT);
  try {
    const scores = await directoryScores(prisma, visible);
    return visible.map(p => ({ ...p, survey: scores.get(p.id) })).concat(providers.slice(visible.length));
  } catch {
    console.warn('Public survey data unavailable. Showing the directory without scores.');
    return providers;
  }
}

function directoryWebsite(value) {
  try {
    const url = new URL(value);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password ||
        /(^|[.])godaddy[.]com$/i.test(url.hostname)) return '';
    return url.href;
  } catch {
    return '';
  }
}

function renderPublicSurvey(survey) {
  if (!survey) return '';
  const period = key => {
    const range = survey.periods[key];
    return range ? escapeHtml(range.start + ' to ' + range.end) : '';
  };
  return `<div class="cms-survey">
    <strong>Medicare caregiver survey</strong>
    <div>Matched to ${escapeHtml(cmsName(survey.name))} · CMS ${escapeHtml(survey.ccn)}</div>
    <dl>
      <div><dt>Would definitely recommend</dt><dd>${survey.recommend == null ? 'Unavailable' : survey.recommend + '%'}</dd>
        ${survey.recommend == null ? '' : '<dd class="cms-period">' + period('recommend') + '</dd>'}</div>
      <div><dt>Caregiver rating</dt><dd>${survey.stars == null ? 'Unavailable' : survey.stars + ' of 5'}</dd>
        ${survey.stars == null ? '' : '<dd class="cms-period">' + period('stars') + '</dd>'}</div>
    </dl>
    <small><a href="https://data.cms.gov/provider-data/dataset/gxki-hrr8">CMS survey data</a> · ${escapeHtml(survey.release)}. Scores apply to the entire certification, which may cover several offices. Missing results do not indicate poor care.</small>
  </div>`;
}

function renderProviderList(providers) {
  if (!providers?.length) {
    return '<p class="text-muted">We have no participating offices listed here. A team based in another city may still serve your ZIP code.</p>';
  }
  return providers
    .map(
      (p) => `
      <article class="provider-card">
        <h3 class="provider-name"><a href="/provider/${providerSlug(p)}">${escapeHtml(normalizeTusconText(p.name))}</a></h3>
        <div class="provider-details">
          ${p.address ? `<div class="p-row">${escapeHtml(p.address)}</div>` : ''}
          ${p.phone ? `<div class="p-row">Phone: ${escapeHtml(p.phone)}</div>` : ''}
          ${directoryWebsite(p.website) ? `<div class="p-row"><a class="p-link" href="${escapeHtml(directoryWebsite(p.website))}" target="_blank" rel="noopener">Visit provider website</a></div>` : ''}
        </div>
        ${renderPublicSurvey(p.survey)}
      </article>`
    )
    .join('\n');
}

function renderComparisonTable() {
  return `
    <div style="overflow-x:auto;-webkit-overflow-scrolling:touch;width:100%;max-width:100%;">
      <table class="compare-table" aria-label="Compare hospice, palliative, and home care">
        <thead>
          <tr>
            <th>Category</th>
            <th>Hospice</th>
            <th>Palliative</th>
            <th>Home Care</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>When used</td><td>Comfort near end of life</td><td>Any stage of serious illness</td><td>Daily living support</td></tr>
          <tr><td>Can include medical team</td><td><span class="tag-yes">Yes</span></td><td><span class="tag-yes">Yes</span></td><td><span class="tag-yes">Sometimes</span></td></tr>
          <tr><td>Works with curative treatment</td><td><span class="tag-no">No</span></td><td><span class="tag-yes">Yes</span></td><td><span class="tag-yes">Yes</span></td></tr>
        </tbody>
      </table>
    </div>
  `;
}

// Mirrors the sitemap lastmod rule: Provider.updatedAt is a genuine
// content-modification timestamp, so derive dateModified from it. Rendering a
// page today does not mean its content changed today, so when there is no real
// timestamp the field is omitted rather than stamped with the current date.
function latestProviderDate(providers = []) {
  const stamps = (providers || [])
    .map((p) => (p && p.updatedAt ? new Date(p.updatedAt) : null))
    .filter((d) => d && !Number.isNaN(d.getTime()));
  if (!stamps.length) return null;
  return new Date(Math.max(...stamps.map((d) => d.getTime()))).toISOString().split('T')[0];
}

// The cited sources must match the service the page is about. This block used
// to cite the Medicare hospice benefit on every page, including home-care
// pages, where Medicare generally does not cover the service at all.
const TRUST_BLOCK_SOURCES = {
  'hospice-care': [
    ['Medicare.gov &mdash; Hospice care coverage', 'https://www.medicare.gov/coverage/hospice-care'],
    ['CMS &mdash; Hospice Center', 'https://www.cms.gov/medicare/payment/fee-for-service-providers/hospice']
  ],
  'home-care': [
    ['Medicare.gov &mdash; What&rsquo;s home health care?', 'https://www.medicare.gov/what-medicare-covers/whats-home-health-care'],
    ['Eldercare Locator (Administration for Community Living)', 'https://eldercare.acl.gov/']
  ],
  'palliative-care': [
    ['Medicare.gov &mdash; Hospice care coverage', 'https://www.medicare.gov/coverage/hospice-care'],
    ['Eldercare Locator (Administration for Community Living)', 'https://eldercare.acl.gov/']
  ]
};

function renderTrustBlock(serviceKey = 'hospice-care') {
  const key = TRUST_BLOCK_SOURCES[serviceKey] ? serviceKey : 'hospice-care';
  const coverageLine = key === 'home-care'
    ? 'Non-medical home care is generally not a Medicare benefit; Medicare may cover short-term skilled home health care ordered by a physician, which is a different service.'
    : 'Medicare and coverage information on this page is drawn from official government sources and is general information, not medical advice.';
  const sources = TRUST_BLOCK_SOURCES[key]
    .map(([label, url]) => `<a href="${url}" rel="nofollow noopener" target="_blank">${label}</a>`)
    .join(', ');
  return `
    <section class="s-card">
      <h3>About this page</h3>
      <p class="text-small">Provider listings come from the Best Hospice and Home Health directory. ${coverageLine}</p>
      <p class="text-small">Sources: ${sources}.</p>
      <p class="text-small">BestHospice.com is an independent directory and is not affiliated with Medicare, CMS, or any U.S. government agency.</p>
    </section>
  `;
}

function renderPageHTML({ title, description, canonical, breadcrumbItems, body, faqSchema, providerSchemas = [], noindex = false, articleSchema = null, patientLanding = false }) {
  title = escapeHtml(title);
  description = escapeHtml(description);
  canonical = escapeHtml(canonical);
  const jsonLd = [];
  if (breadcrumbItems?.length) jsonLd.push(renderBreadcrumbList(breadcrumbItems));
  if (articleSchema) jsonLd.push(articleSchema);
  if (faqSchema) jsonLd.push(faqSchema);
  if (providerSchemas?.length) {
    providerSchemas.forEach((p) => {
      const schema = renderProviderSchema(p);
      if (schema) jsonLd.push(schema);
    });
  }
  return `<!DOCTYPE html>
  <html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <script src="/cookie-consent.js?v=2" defer></script>
    ${patientLanding ? `<link rel="preload" href="/fonts/dm-sans-v17-latin.woff2" as="font" type="font/woff2" crossorigin>
    <link rel="preload" href="/fonts/lora-v37-latin.woff2" as="font" type="font/woff2" crossorigin>
    <link rel="stylesheet" href="/styles/city-care.bundle.css?v=1">` : ''}
    <script src="/analytics-tracker.js?v=5" defer></script>
    <script src="/attribution.js" defer></script>
    <script src="/marketing-consent-loader.js?v=3" defer></script>
    <title>${title}</title>
    <meta name="description" content="${description}" />
    ${noindex ? '<meta name="robots" content="noindex, follow" />' : ''}
    <link rel="canonical" href="${canonical}" />
    <meta property="og:type" content="website" />
    <meta property="og:url" content="${canonical}" />
    <meta property="og:title" content="${title}" />
    <meta property="og:description" content="${description}" />
    <meta property="og:image" content="https://www.besthospice.com/BestHospiceandHomeHealthNew.png" />
    <meta name="twitter:card" content="summary_large_image" />
    <meta name="twitter:title" content="${title}" />
    <meta name="twitter:description" content="${description}" />
    <meta name="twitter:image" content="https://www.besthospice.com/BestHospiceandHomeHealthNew.png" />
    ${patientLanding ? '' : `<link rel="stylesheet" href="/styles-modern.css" />
    <link rel="stylesheet" href="/styles/main.css" />
    <link rel="stylesheet" href="/styles/site-theme.css?v=2">
    ${body.includes('cms-lookup') ? '<link rel="stylesheet" href="/styles/directory-survey.css">' : ''}`}
    <script src="/abel-chat.js?v=2" defer></script>
    <script type="application/ld+json">${JSON.stringify(jsonLd).replace(/</g, '\\u003c')}</script>
    ${patientLanding ? '<script src="/az-agencies.js?v=2" defer></script>' : ''}
</head>
  <body class="seo-page${patientLanding ? ' patient-landing' : ''}">
    <div class="page-shell">
      <header class="hero">
        <div class="hero-top">
          <div class="brand">
            <img src="/BestHospiceandHomeHealthNew.png" alt="Best Hospice and Home Health logo" class="brand-logo" srcset="/images/best-hospice-240.webp 240w, /images/best-hospice-318.webp 318w, /images/best-hospice-480.webp 480w, /images/best-hospice-720.webp 720w, /BestHospiceandHomeHealthNew.png 960w" sizes="${body.includes('class="city-request-layout"') ? '(max-width: 850px) 150px, ' : ''}200px" width="960" height="308">
          </div>
          <button class="menu-toggle" aria-label="Toggle menu" aria-expanded="false">
            <span></span><span></span><span></span>
          </button>
          <div class="top-links" id="topLinks">
            <a class="pill" href="/provider.html">Are you a hospice provider? <u>Click here</u> to join BestHospice.com</a>
            <a class="pill ghost-pill" href="/why.html">Who We Are</a>
            <a class="pill ghost-pill" href="/provider-dashboard.html">Provider Dashboard</a>
            <a class="pill ghost-pill" href="/provider-billing.html">Provider Billing</a>
            <a class="pill ghost-pill" href="/locations.html">Locations We Currently Serve</a>
            <a class="pill ghost-pill" href="/cities.html">Browse Cities</a>
            <a class="pill ghost-pill" href="/faq-blog.html">FAQ & Blog Posts</a>
            <a class="pill ghost-pill" href="/education.html">Education Hub</a>
            <a class="pill ghost-pill" href="/contact.html">Contact Us</a>
          </div>
        </div>
      </header>
      ${body}
    </div>
    <footer class="site-footer">
      <div class="footer-inner">
        <div class="footer-brand">Best Hospice and Home Health</div>
        <div class="footer-meta">Contact: contact@besthospice.com • United States</div>
        <div class="footer-links">
          <a href="/privacy.html">Privacy Policy</a>
          <a href="/cookie-policy.html">Cookie Policy</a>
          <a href="/terms.html">Terms of Service</a>
          <a href="/refund-policy.html">Refund & Cancellation Policy</a>
          <a href="/provider-billing.html">Provider Billing</a>
          <a href="/sitemap.html">HTML Sitemap</a>
        </div>
      </div>
    </footer>
    <script>
      (() => {
        const toggle = document.querySelector('.menu-toggle');
        const links = document.getElementById('topLinks');
        if (toggle && links) {
          toggle.addEventListener('click', () => {
            const open = links.classList.toggle('open');
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
          });
        }

      })();
    </script>
  </body>
  </html>`;
}

function emptyDirectoryHelp(serviceKey, providers) {
  if (providers.length || serviceKey === 'hospice-care') return '';
  const palliative = serviceKey === 'palliative-care';
  const note = palliative
    ? 'Ask your clinician or hospital care team about local palliative care consultations and whether visits can happen at home.'
    : 'Ask an agency which daily tasks it can help with, the minimum visit length and the hourly cost.';
  return `<div class="directory-help"><p>${note}</p>
    <p><a href="/search.html?care=${palliative ? 'palliative' : 'home'}#search-form">Ask for help finding ${palliative ? 'palliative care' : 'home care'}</a> or call Best Hospice at <a href="tel:+12057391592">(205) 739-1592</a>.</p></div>`;
}

function renderDirectoryLookup(inline = false) {
  return `<section class="content-section cms-lookup">
    <h2>Which hospices have served your ZIP code?</h2>
    <p>Compare caregiver ratings and recommendations from Medicare. This public list includes hospices outside our network. Check current availability with each team.</p>
    <iframe class="cms-zip" src="/compare-hospices.html#directory-search" title="Compare Medicare hospice records by ZIP code" loading="lazy" referrerpolicy="no-referrer" width="100%" height="190" style="border:0;display:block"></iframe>
    <a href="/compare-hospices.html">Open the full hospice comparison →</a>
    <p>Want to speak to someone? <a href="${inline ? '#search-form' : '/search.html?care=hospice#search-form'}">Request a hospice callback</a> from participating providers. Comparing alone does not contact anyone.</p>
  </section>`;
}

function renderCityRequest(city, zipFirst = false) {
  return `
    <div data-care-cookies></div>
    <script>
      (() => {
        const slot = document.currentScript.previousElementSibling;
        try {
          if (['granted', 'denied'].includes(localStorage.getItem('bhhh_cookie_consent_v1'))) return;
        } catch (_) {}
        slot.setAttribute('data-pending', '');
        document.addEventListener('DOMContentLoaded', () => slot.removeAttribute('data-pending'), {once:true});
      })();
    </script>
    <div class="city-request-layout">
      <div class="city-care-intro">
        <p class="city-eyebrow">${escapeHtml(city.toUpperCase())}, ARIZONA</p>
        <h1 id="city-care-title">Hospice care <em>in ${escapeHtml(city)}</em></h1>
        <p class="city-care-summary">Looking for hospice for yourself or someone you love? Start with the ZIP code where care is needed. You can ask about availability, costs and what to expect on the first visit.</p>
        <p class="city-assurance">Free for families<span> · No obligation · No account required</span></p>
        <a class="city-call" href="tel:+12057391592" data-care-call>Call <span class="city-call-name">Best Hospice</span> <span>(205) 739-1592</span></a>
      </div>
      <form id="search-form" aria-labelledby="callback-title" class="city-callback city-care-card city-care-primary" action="/search-results.html" method="post" data-city-request${zipFirst ? ' data-zip-first' : ''}>
        ${zipFirst ? `<div class="zip-intro" hidden>
          <p class="zip-step">Step 1 of 2</p>
          <h2 id="zip-intro-title">Find care for someone you love</h2>
          <p>Enter the ZIP code where care is needed to see how many participating providers match.</p>
        </div>` : ''}
        ${zipFirst ? `<div class="zip-result" hidden>
          <div class="zip-meta"><span class="zip-step">Step 2 of 2</span><button type="button" class="zip-link" data-change-zip>Change ZIP</button></div>
          <h2 id="zip-match-title" tabindex="-1"></h2>
          <p data-match-explanation></p>
        </div>` : ''}
        <div class="callback-heading">
          <h2 id="callback-title">Request a free callback</h2>
          <p>We’ll check your ZIP and show you if there’s a match. Local providers may call to discuss care.</p>
        </div>
        <div class="city-fields">
          <label>Care ZIP code
            <input name="zip" inputmode="numeric" pattern="[0-9]{5}" maxlength="5" placeholder="5-digit ZIP" autocomplete="postal-code" required>
          </label>
          <label>${zipFirst ? 'How soon do you need help?' : 'When needed?'}
            <select name="timeline" required>
              <option value="">Select timing</option>
              <option>Urgently (within days)</option>
              <option>Within 1-2 weeks</option>
              <option>Within a month</option>
              <option>Just researching</option>
            </select>
          </label>
        </div>
        ${zipFirst ? `<div class="zip-actions" hidden>
          <button type="button" data-check-zip>Find care near me <span aria-hidden="true">→</span></button>
          <p role="status" data-zip-status></p>
          <button type="button" class="zip-link" data-skip-preview hidden>Continue without a preview</button>
          <p class="zip-trust">Free for families · No obligation · No account needed</p>
          <p>Checking your ZIP won’t contact anyone.</p>
        </div>` : ''}
        <label>${zipFirst ? 'What’s the best number to reach you?' : 'Callback number'}
          <input name="contactPhone" type="tel" autocomplete="tel" maxlength="40" placeholder="(555) 123-4567" required>
        </label>
        <details>
          <summary>Add your name and email (optional)</summary>
          <div class="city-fields">
            <label>Your name<input name="contactName" autocomplete="name" placeholder="First and last name"></label>
            <label>Email address<input name="contactEmail" type="email" autocomplete="email" maxlength="254" placeholder="you@example.com"></label>
          </div>
        </details>
        <label class="request-scope"><span class="city-scope-label">Who may contact you?</span>
          <select name="careScope" required>
            <option value="hospice">Hospice providers only</option>
            <option value="palliative">Palliative care providers only</option>
            <option value="home">Home care providers only</option>
            <option value="any">All care types / I’m not sure</option>
          </select>
        </label>
        <div class="scope-preview" hidden>
          <button type="button" data-preview>See who could call</button>
          <p role="status" data-summary></p>
          <details hidden><summary>See matching locations</summary><ul></ul></details>
        </div>
        <label class="city-permission">
          <input name="consent" type="checkbox" required>
          <span>I agree to share my request with participating providers who may contact me. More than one provider may receive it. I agree to the <a href="/privacy.html">Privacy Policy</a>, <a href="/cookie-policy.html">Cookie Policy</a> and <a href="/terms.html">Terms of Service</a>.</span>
        </label>
        <button type="submit" disabled>Request a free callback <span aria-hidden="true">→</span></button>
        <p class="city-fallback">If the form doesn’t load, <a href="tel:+12057391592" data-care-call>call Best Hospice</a>.</p>
        <p class="city-match-note">Each provider confirms coverage and availability.</p>
      </form>
      ${zipFirst ? `<script>
        // Paint the ZIP screen before deferred scripts run. Keep the ordinary
        // callback form available if the ZIP enhancement fails to initialize.
        (() => {
          if (!window.fetch || !window.AbortController) return;
          const form = document.currentScript.previousElementSibling;
          const intro = form.querySelector('.zip-intro');
          const actions = form.querySelector('.zip-actions');
          actions.inert = true;
          form.dataset.step = 'zip';
          document.addEventListener('DOMContentLoaded', () => {
            actions.inert = false;
            if (intro.hidden) delete form.dataset.step;
          }, {once:true});
        })();
      </script>` : ''}
      <script src="/care-contact.js?v=5" defer></script>
      <script src="/care-options.js?v=1" defer></script>
      ${zipFirst ? '<script src="/phoenix-care.js?v=2" defer></script>' : ''}
    </div>`;
}

function renderCityPage({ serviceKey, city, state, providers = [] }) {
  const service = serviceConfig[serviceKey];
  const cityState = cityStateString(city, state);
  const stateName = stateNameMap[(state || '').toLowerCase()] || (state || '').toUpperCase();
  const providerCount = providers.length;
  const providerLine = providerCount
    ? `We currently list ${providerCount} ${providerCount === 1 ? 'provider' : 'providers'} in ${cityState}.`
    : `We are actively expanding coverage in ${cityState}.`;
  const localResources = `Local resources in ${cityState} often include hospital care coordinators, Medicare counseling, and caregiver support groups. Providers can guide you to the right local options.`;
  // placeSlug must be declared before locationMetadata() reads it, or every
  // city page throws a ReferenceError from the temporal dead zone.
  const placeSlug = `${slugify(city)}-${(state || '').toLowerCase()}`;
  const canonical = `${CANONICAL_DOMAIN}/${serviceKey}/${placeSlug}`;
  const cityMeta = locationMetadata({
    serviceName: service.name, placeLabel: cityState, serviceKey, placeSlug,
    providerCount: providers.length, scope: 'city'
  });
  const guide = serviceKey === 'hospice-care' && arizonaCareGuides[placeSlug];
  const arizonaPilotCity = Boolean(guide);
  const inlineRequest = arizonaPilotCity && [
    'phoenix-az', 'tucson-az', 'scottsdale-az', 'chandler-az', 'mesa-az', 'glendale-az', 'fountain-hills-az'
  ].includes(placeSlug);
  const summary = cmsLocationSummary.places?.[`${serviceKey}/${placeSlug}`];
  const title = guide ? guide.title.replace('{count} ', summary?.agencies?.length ? summary.agencies.length + ' ' : '') : cityMeta.title;
  const description = guide
    ? guide.description || `Find hospice care in ${cityState}. Compare Medicare quality measures, check your ZIP and request a call from a local hospice. Free for families.` : cityMeta.description;
  const cityFaqs = guide ? [[guide.question, guide.answer], [guide.compareQuestion, guide.compareAnswer], ...(service.faq || [])] : (service.faq || []);
  // One published percentage per agency. Never treat suppressed scores as zero
  // or present this median as a pooled percentage of local families.
  const rates = guide && summary?.agencies
    ? summary.agencies.map(h => h.recommend).filter(Number.isFinite).sort((a,b) => a-b) : [];
  const mid = Math.floor(rates.length / 2);
  const median = rates.length % 2 ? rates[mid] : (rates.length ? (rates[mid - 1] + rates[mid]) / 2 : null);
  const cityComparison = guide && summary?.agencies?.length && cmsLocationSummary.arizona;
  const hasComparison = Boolean(cmsLocationSummary.places?.[`${serviceKey}/${placeSlug}`]);
  const localGuide = guide ? `
    <section class="content-section">
      <h2>Choosing hospice care in ${escapeHtml(cityState)}</h2>
      <p><a href="/compare-hospices.html">Compare hospices by care ZIP code</a> using Medicare caregiver surveys. A hospice can serve your neighborhood even if its office is in another city.</p>
      <h3>${escapeHtml(guide.prompt)}</h3>
      <p>${escapeHtml(guide.intro)}</p>
      ${['tucson-az','phoenix-az'].includes(placeSlug) ? `<p><a href="/guides/hospice-care-${placeSlug.slice(0,-3)}-arizona">Read the ${escapeHtml(city)} guide to care transitions and coverage</a></p>` : ''}
      <h3>Support for family caregivers</h3>
      <p><a href="${escapeHtml(guide.url)}">${escapeHtml(guide.resource)}</a> ${escapeHtml(guide.help)}</p>
      <h3>What to compare before you call</h3>
      <p>${hasComparison ? `Use the <a href="#medicare-comparison">Medicare comparison for ${escapeHtml(city)}</a> to ask` : 'Ask'} how often the team visits and how it supports families after hours. Published scores reflect past care. Ask each provider to confirm current availability, the care address and insurance coverage.</p>
      <p>Read about <a href="/guides/how-to-pay-for-hospice-care-arizona">paying for hospice in Arizona</a> or <a href="/guides/palliative-care-vs-hospice-arizona">the difference between palliative care and hospice</a>.</p>
      <p><a href="${inlineRequest ? '#search-form' : '/search.html?care=hospice#search-form'}">Request a call about care in ${escapeHtml(city)}</a>. The search is free for families. Providers can subscribe to analytics and reports. We charge no referral fees.</p>
    </section>` : '';
  const breadcrumbItems = [
    { name: 'Home', url: `${CANONICAL_DOMAIN}/` },
    { name: service.name, url: `${CANONICAL_DOMAIN}/${serviceKey}` },
    { name: stateName, url: `${CANONICAL_DOMAIN}/${serviceKey}/${(state || '').toLowerCase()}` },
    { name: cityState, url: canonical }
  ];
  const faqSchema = renderFAQSchema(cityFaqs);
  const displayProviders = providers.slice(0, LOCATION_PROVIDER_DISPLAY_LIMIT)
    .map(p => ({ ...p, name: normalizeTusconText(p.name) }));
  const providerSchemas = displayProviders;
  const cityModified = [latestProviderDate(providers), guide?.updated].filter(Boolean).sort().pop();
  const articleSchema = {
    '@context': 'https://schema.org',
    '@type': 'Article',
    headline: guide ? title : `${service.name} in ${cityState}: Providers, Cost & Eligibility`,
    description,
    url: canonical,
    ...(cityModified ? { dateModified: cityModified } : {}),
    publisher: { '@type': 'Organization', name: 'Best Hospice and Home Health', url: 'https://www.besthospice.com' }
  };
  const cityFaqItems = cityFaqs
    .map(
      ([q, a]) => `
                <div class="faq-simple-item faq-item">
                  <h3>${escapeHtml(q)}</h3>
                  <p>${escapeHtml(a)}</p>
                </div>
              `
    )
    .join('');

  const zipIntro = `
      <div class="city-care-intro"><p class="city-eyebrow">FOR FAMILIES IN ${escapeHtml(city.toUpperCase())}, ARIZONA</p>
        <h1 id="city-care-title">Hospice care in ${escapeHtml(city)}.<br><em>A clearer next step.</em></h1>
        <p class="city-care-summary">Tell us where and when care is needed so nearby hospice providers can reach you. Free for families.</p>
        <div class="city-actions"><a class="city-request-link" href="/search.html?care=hospice#search-form">Request hospice care <span aria-hidden="true">→</span></a>
          <a class="city-call" href="tel:+12057391592" data-care-call>Call Best Hospice <span>(205) 739-1592</span></a>
        </div>
      </div>
    `;
  const zipPanel = `
        <div class="city-care-card city-care-primary">
          <span class="city-care-icon" aria-hidden="true">♡</span><p class="city-eyebrow">START HERE</p>
          <h2>Care starts<br>close to home.</h2>
          <p>Looking in ${escapeHtml(city)} or a nearby community? Your exact ZIP helps us check available partner matches.</p>
          <form action="/search.html" method="get" class="city-zip-form">
            <input type="hidden" name="care" value="hospice">
            <label for="care-zip">ZIP code where care is needed</label>
            <div><input id="care-zip" name="zip" type="text" inputmode="numeric" autocomplete="postal-code" pattern="[0-9]{5}" maxlength="5" required placeholder="5-digit ZIP" aria-describedby="city-zip-help"><button type="submit">Find care <span aria-hidden="true">→</span></button></div>
            <p id="city-zip-help">Next: tell us how to reach you and when care is needed. Entering a ZIP here does not send a request.</p>
          </form>
          <p class="city-care-free">Free for families · No account needed</p>
        </div>`;
  const patientHero = arizonaPilotCity ? `
    <section class="city-care-hero${inlineRequest ? ' city-direct' : ''}" aria-labelledby="city-care-title">
      ${inlineRequest ? renderCityRequest(city, placeSlug === 'phoenix-az') : zipIntro}
      <div class="${inlineRequest ? 'city-direct-guides' : 'city-care-deck'}">
        ${inlineRequest ? '' : zipPanel}
        <div class="city-care-side">
          ${cityComparison ? `<a class="city-care-card" href="#agency-scores">
            <span class="city-eyebrow">MEDICARE DATA · ${escapeHtml(cityComparison.release)}</span>
            <h2>Compare ${summary.agencies.length} hospices near ${escapeHtml(city)}</h2>
            <p>${rates.length} have published caregiver recommendations. ${summary.extraRecommendations ? `That includes ${summary.extraRecommendations} without a star rating.` : 'See how their scores compare.'}</p>
            <span class="city-card-link">See hospice names and scores <span aria-hidden="true">→</span></span>
          </a>` : `<a class="city-care-card" href="#city-care-guide"><h2>Your ${escapeHtml(city)} care guide</h2><p>Review local options and prepare for a conversation with a hospice team.</p></a>`}
          ${inlineRequest ? '<div data-care-tools></div>' : ''}
          <a class="city-care-card" href="/guides/how-to-pay-for-hospice-care-arizona"><span class="city-eyebrow">UNDERSTAND THE COST</span><h2>Who pays for hospice in Arizona?</h2><p>Learn about Medicare hospice coverage and questions to ask about costs.</p><span class="city-card-link">Explore payment options <span aria-hidden="true">→</span></span></a>
        </div>
      </div>
      <div class="city-care-steps" aria-label="How finding care works"><p><strong>01 · Enter a ZIP</strong>Use the location where care will be provided, even if you live elsewhere.</p><p><strong>02 · Share your request</strong>Enter a phone number and choose when you need care. Email is optional.</p><p><strong>03 · Explore the next step</strong>We check partner matches. Coverage and acceptance must be confirmed with the provider.</p></div>
    </section>` : '';
  const cityBreadcrumb = `
    <div class="breadcrumb">
      <a href="/">Home</a><span>></span>
      <a href="/${serviceKey}">${service.name}</a><span>></span>
      <a href="/${serviceKey}/${(state || '').toLowerCase()}">${stateName}</a><span>></span>
      ${cityState}
    </div>`;
  const body = `
    ${inlineRequest ? '' : cityBreadcrumb}
    ${arizonaPilotCity ? patientHero : `
    <section class="page-hero">
      <div class="hero-inner">
        <div class="hero-chip"><span class="hero-chip-dot"></span>Local Providers</div>
        <h1>${service.name} in ${cityState}: Providers, Cost & Eligibility</h1>
        <p class="hero-sub">${fillTemplate(service.direct, { cityState })}</p>
        <div class="hero-btns">
          <a class="btn-primary" href="/search.html?care=${serviceKey.split('-')[0]}#search-form">Find matched providers now</a>
          <a class="btn-outline" href="/${serviceKey}/${(state || '').toLowerCase()}">Explore ${stateName}</a>
        </div>
        <div class="hero-trust">
          <div class="trust-pill">Commission-free platform</div>
          <div class="trust-pill">No family referral fees</div>
          <div class="trust-pill">Provider directory</div>
        </div>
      </div>
    </section>
    `}
    ${inlineRequest ? cityBreadcrumb : ''}
    <main id="city-care-guide" class="page-wrap" style="position:relative;z-index:0;">
      <div class="two-col">
        <div class="left-col">
          <section class="content-section">
            <h2>${cityComparison ? `How do I choose a hospice in ${escapeHtml(city)}?` : 'Local overview'}</h2>
            ${cityComparison ? `<p>${escapeHtml(guide.callTip)}</p>
              ${rates.length >= 3 ? `<p>For the ${rates.length} hospices in our ${escapeHtml(city)} comparison with published results, the median recommendation score was <strong>${median}%</strong>. Each score is the share of surveyed caregivers who would definitely recommend that hospice. Each hospice counts once. We leave out missing scores.</p>` : ''}
              <p class="az-shortcuts"><a href="#agency-scores">Compare ${escapeHtml(city)} hospice scores</a> · <a href="/guides/arizona-hospice-quality-report">Arizona hospice quality report</a> · <a href="https://www.medicare.gov/care-compare/en/assets/resources/hospice/HospiceChecklist-Final-Clean.pdf">Medicare’s questions to ask a hospice (PDF)</a></p>` : ''}
            <p>${providerLine}</p>
            <p>${guide && hasComparison ? 'The directory shows local listings. The Medicare section also includes agencies outside our network. Only matched partners can receive your care request.' : localResources}</p>
          </section>
          ${localGuide}
          ${serviceKey === 'hospice-care' ? renderDirectoryLookup(inlineRequest) : ''}
          <section class="content-section">
            <h2>Participating ${service.name.toLowerCase()} providers in ${cityState}</h2>
            <div class="provider-stack">
              ${renderProviderList(displayProviders)}${emptyDirectoryHelp(serviceKey, displayProviders)}
            </div>
          </section>
${renderCmsLocationSection(serviceKey, placeSlug, inlineRequest)}
          <section class="content-section">
            <h2>Cost & Coverage</h2>
            <p>${arizonaPilotCity ? 'Medicare covers hospice services in the plan of care for eligible patients. Up to $5 per outpatient prescription for pain and symptom management and 5% coinsurance for inpatient respite care can apply. Room and board generally is not covered. Ask the hospice to verify your benefits and explain any costs before enrolling.' : fillTemplate(service.cost, { stateName })}</p>
          </section>
          <section class="content-section">
            <h2>When to Choose ${service.name}</h2>
            <p>${service.eligibility}</p>
          </section>
          ${guide ? '' : `<section class="content-section">
            <h2>Local note for ${cityState}</h2>
            <p>${service.localNotes ? fillTemplate(service.localNotes, { stateName }) : ''}</p>
          </section>`}
          <section class="content-section">
            <h2>Compare Hospice, Palliative, and Home Care</h2>
            ${renderComparisonTable()}
          </section>
          <section class="content-section faq-section">
            <h2>FAQs</h2>
            <div class="faq-simple-list faq-list">
              ${cityFaqItems}
            </div>
          </section>
        </div>
        <aside class="page-sidebar">
          <section class="s-card featured">
            <h3>Need care now?</h3>
            <p>Request a callback from nearby providers. Free for families.</p>
            <a class="btn-sidebar" href="${inlineRequest ? '#search-form' : '/search.html?care=' + serviceKey.split('-')[0] + '#search-form'}">${inlineRequest ? 'Request a free callback' : 'Start your search'}</a>
          </section>
          <section class="s-card">
            <h3>Quick facts</h3>
            <ul class="cov-list">
              <li class="cov-row"><span class="cov-label">City</span><span>${cityState}</span></li>
              <li class="cov-row"><span class="cov-label">Providers listed</span><span>${providerCount}</span></li>
              <li class="cov-row"><span class="cov-label">Service</span><span>${service.name}</span></li>
            </ul>
          </section>
          ${renderTrustBlock(serviceKey)}
          <section class="s-card">
            <h3>Explore more</h3>
            <ul class="link-list">
              ${guide ? guide.related.map(slug => {
                const name = slug.slice(0, -3).split('-').map(word => word[0].toUpperCase() + word.slice(1)).join(' ');
                return `<li><a href="/hospice-care/${slug}">Hospice care in ${name}</a></li>`;
              }).join('') : ''}
              ${nearbyCityLinks(city, state)
                .map((l) => `<li><a href="${l.url}">${l.name}<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M7 4l6 6-6 6"/></svg></a></li>`)
                .join('')}
            </ul>
          </section>
        </aside>
      </div>
    </main>
  `;
  return renderPageHTML({ title, description, canonical, breadcrumbItems, body, faqSchema, providerSchemas, noindex: !serviceLocationIndexable(serviceKey, placeSlug), articleSchema: serviceKey === 'hospice-care' ? articleSchema : null, patientLanding: arizonaPilotCity });
}

// Genuinely state-specific material, keyed by service and state. Every factual
// claim must carry a source that resolves; anything we cannot cite does not go
// here. Deliberately sparse: a state gets an entry only when there is real
// local substance to add, never to pad word count.
const STATE_ENRICHMENT = {
  'home-care': {
    az: {
      heading: 'Home care in Arizona: what is licensed, and what is not',
      html: `
      <p>Arizona draws a legal line between two things families often hear described with the same words. Under <a href="https://www.azleg.gov/ars/36/00151.htm" rel="nofollow noopener" target="_blank">A.R.S. &sect;&nbsp;36-151</a>, a <strong>home health agency</strong> is one &ldquo;primarily engaged in providing skilled nursing services and other therapeutic services,&rdquo; and home health services must include &ldquo;part-time or intermittent nursing care provided by or under the supervision of a registered professional nurse.&rdquo;</p>
      <p><strong>Personal care and homemaker services are excluded from that definition.</strong> Arizona classifies them separately, as supportive services. So an agency that helps with bathing, dressing, meals, mobility and companionship generally is <em>not</em> licensed by the state as a home health agency &mdash; not because it is doing anything wrong, but because that license covers skilled clinical care, which is a different service.</p>
      <p>Why this matters when you are choosing: if an agency tells you it provides skilled nursing, physical therapy or wound care, it should hold an Arizona home health agency license under <a href="https://www.azleg.gov/ars/36/00425-01.htm" rel="nofollow noopener" target="_blank">A.R.S. &sect;&nbsp;36-425.01</a>, and you can check that. If it provides non-medical help at home, there is no equivalent license to look up, so ask instead about caregiver screening, training, supervision, backup coverage when a caregiver calls out, and whether they carry liability and workers' compensation insurance.</p>
      <h3>Check an agency's license yourself</h3>
      <p>The Arizona Department of Health Services publishes a <a href="https://hsapps.azdhs.gov/ls/sod/Provider.aspx" rel="nofollow noopener" target="_blank">public licensing lookup</a> that also shows statements of deficiency from inspections. Search the agency's name. A deficiency on record is not automatically disqualifying &mdash; read what it was, when it happened, and whether it was corrected &mdash; but an agency claiming to provide skilled care with no license at all is worth a direct question.</p>
      <h3>How Arizona families pay for care at home</h3>
      <p>Non-medical home care is usually paid privately. Medicare does not cover it as a benefit, and this is the single most common misunderstanding families arrive with: Medicare may pay for short-term skilled home <em>health</em> care ordered by a physician, but not for ongoing help with daily living.</p>
      <p>The main public route in Arizona is the <strong>Arizona Long Term Care System (ALTCS)</strong>, the state's Medicaid long-term care program. Per <a href="https://www.azahcccs.gov/Members/GetCovered/Categories/ALTCS.html" rel="nofollow noopener" target="_blank">AHCCCS</a>, ALTCS is &ldquo;health insurance for individuals who have an age related, and/or physical, and/or intellectual/developmental disability, and who require nursing facility level of care,&rdquo; and its covered services include <strong>attendant care, personal care and homemaker services</strong> delivered at home rather than in a facility. Eligibility requires both a nursing-facility level of care determination and meeting income and resource limits. Applications go through Health-e-Arizona Plus (HEAplus) or paper form DE-828.</p>
      <p>Applying takes time, so it is worth starting the ALTCS assessment before care is urgently needed, and asking any agency you speak to whether they are contracted with ALTCS &mdash; not every agency is.</p>
      <h3>Free, independent help comparing options</h3>
      <p>Arizona is covered by Area Agencies on Aging, funded under the federal Older Americans Act. They provide caregiver support, benefits counseling and referrals at no charge, and they do not sell care. The federal <a href="https://eldercare.acl.gov/" rel="nofollow noopener" target="_blank">Eldercare Locator</a> will identify the Area Agency on Aging for your ZIP code, or you can reach it at 1-800-677-1116.</p>`,
      sources: [
        ['A.R.S. § 36-151 — definitions of home health agency and home health services', 'https://www.azleg.gov/ars/36/00151.htm'],
        ['A.R.S. § 36-425.01 — home health agency licensure', 'https://www.azleg.gov/ars/36/00425-01.htm'],
        ['Arizona Department of Health Services — licensing lookup and statements of deficiency', 'https://hsapps.azdhs.gov/ls/sod/Provider.aspx'],
        ['AHCCCS — Arizona Long Term Care System (ALTCS)', 'https://www.azahcccs.gov/Members/GetCovered/Categories/ALTCS.html'],
        ['Eldercare Locator (Administration for Community Living)', 'https://eldercare.acl.gov/']
      ]
    }
  }
};

function renderStateEnrichment(serviceKey, stateCode) {
  const entry = (STATE_ENRICHMENT[serviceKey] || {})[stateCode];
  if (!entry) return '';
  const sources = (entry.sources || [])
    .map(([label, url]) => `<li><a href="${url}" rel="nofollow noopener" target="_blank">${label}</a></li>`)
    .join('');
  return `
      <section class="content-section">
        <h2>${entry.heading}</h2>
        ${entry.html}
        <h3>Sources</h3>
        <ul class="link-list">${sources}</ul>
        <p class="text-small">Program rules and eligibility limits change. Confirm current details with the agency or program directly. This is general information, not medical, legal or financial advice.</p>
      </section>`;
}

function renderStatePage({ serviceKey, state, providers = [] }) {
  const service = serviceConfig[serviceKey];
  const stateName = stateNameMap[(state || '').toLowerCase()] || (state || '').toUpperCase();
  const stateCode = (state || '').toLowerCase();
  // Arizona previously had a hardcoded intro asserting "over 1.8 million
  // residents aged 65 and older" and that Phoenix "accounts for more than 65%
  // of the state's hospice utilization". Neither figure carried a source and
  // neither could be verified, so both are gone rather than reworded. It also
  // rendered identically on the hospice, palliative and home-care pages while
  // talking only about hospice.
  const stateIntro = fillTemplate(service.direct, { cityState: stateName });
  const stateMeta = locationMetadata({
    serviceName: service.name, placeLabel: stateName, serviceKey, placeSlug: stateCode,
    providerCount: providers.length, scope: 'state'
  });
  const title = stateMeta.title;
  const description = stateMeta.description;
  const canonical = `${CANONICAL_DOMAIN}/${serviceKey}/${stateCode}`;
  const breadcrumbItems = [
    { name: 'Home', url: `${CANONICAL_DOMAIN}/` },
    { name: service.name, url: `${CANONICAL_DOMAIN}/${serviceKey}` },
    { name: stateName, url: canonical }
  ];
  const faqSchema = renderFAQSchema(service.faq || []);
  const normalizedProviders = providers.map(normalizeProviderCitySpelling);
  const displayProviders = normalizedProviders.slice(0, LOCATION_PROVIDER_DISPLAY_LIMIT);
  const providerSchemas = displayProviders;
  const cities = Array.from(new Set(normalizedProviders.map((p) => p.city))).filter(Boolean).slice(0, 20);
  const body = `
    <div class="breadcrumb">
      <a href="/">Home</a><span>></span>
      <a href="/${serviceKey}">${service.name}</a><span>></span>
      ${stateName}
    </div>
    <section class="page-hero">
      <div class="hero-inner">
        <div class="hero-chip"><span class="hero-chip-dot"></span>${stateName}</div>
        <h1>${service.name} in ${stateName}</h1>
        <p class="hero-sub">${stateIntro}</p>
        ${serviceKey === 'hospice-care' && stateCode === 'az' ? '<div class="hero-btns"><a class="btn-primary" href="/search.html?care=hospice#search-form">Request hospice care</a><a class="btn-outline" href="tel:+12057391592" data-care-call>Call Best Hospice at (205) 739-1592</a></div>' : ''}
      </div>
    </section>
    <main class="page-wrap" style="position:relative;z-index:0;padding-top:48px; padding-bottom:56px;">
      ${serviceKey === 'hospice-care' && stateCode === 'az' ? `<section class="content-section"><h2>Compare Arizona hospices by city</h2>
        <p>Choose the city where care is needed to compare hospice offices, Medicare scores and questions to ask before the first visit. Confirm coverage for the exact address with each agency.</p>
        <ul style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:10px">
          ${Object.keys(arizonaCareGuides).sort().map(slug => {
            const name = slug.slice(0,-3).split('-').map(word => word[0].toUpperCase() + word.slice(1)).join(' ');
            return `<li><a href="/hospice-care/${slug}">Hospice care in ${escapeHtml(name)}</a></li>`;
          }).join('')}
        </ul>
        <p><a href="/guides/arizona-hospice-quality-report">Arizona hospice quality report</a> explains where family feedback is available and what to ask if a rating is missing.</p></section>` : ''}
      ${serviceKey === 'hospice-care' ? renderDirectoryLookup() : ''}
      <section class="content-section">
        <h2>Participating ${service.name.toLowerCase()} providers in ${stateName}</h2>
        <div class="provider-stack">${renderProviderList(displayProviders)}${emptyDirectoryHelp(serviceKey, displayProviders)}</div>
      </section>
      <section class="content-section">
        <h2>Browse cities in ${stateName}</h2>
        <ul class="link-list">${cities
          .map((c) => `<li><a href="${CANONICAL_DOMAIN}/${serviceKey}/${slugify(c)}-${stateCode}">${c}, ${state.toUpperCase()}<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M7 4l6 6-6 6"/></svg></a></li>`)
          .join('')}</ul>
      </section>
      <section class="content-section">
        <h2>Cost & Coverage</h2>
        <p>${fillTemplate(service.cost, { stateName })}</p>
      </section>
      ${renderStateEnrichment(serviceKey, stateCode)}
      ${renderCmsLocationSection(serviceKey, stateCode)}
      <section class="content-section">
        <h2>When to Choose ${service.name}</h2>
        <p>${service.eligibility}</p>
      </section>
      <section class="content-section">
        <h2>Local note for ${stateName}</h2>
        <p>${service.localNotes ? fillTemplate(service.localNotes, { stateName }) : ''}</p>
      </section>
      <section class="content-section">
        <h2>Compare Hospice, Palliative, and Home Care</h2>
        ${renderComparisonTable()}
      </section>
      <section class="content-section">
        <h2>FAQs</h2>
        ${renderSimpleFaqItems(service.faq || [])}
      </section>
      ${renderTrustBlock(serviceKey)}
    </main>
  `;
  return renderPageHTML({ title, description, canonical, breadcrumbItems, body, faqSchema, providerSchemas, noindex: !serviceLocationIndexable(serviceKey, stateCode) });
}

function renderHubPage({ serviceKey, states = [] }) {
  const service = serviceConfig[serviceKey];
  const longGuide = HUB_LONGFORM_CONTENT[serviceKey];
  // "Verified" removed: there is no provider verification field or process in
  // the data model, so the claim cannot be substantiated in a search snippet.
  const titleMap = {
    'hospice-care': 'Hospice Care: Coverage, Eligibility & Finding Providers | Best Hospice',
    'palliative-care': 'Palliative Care: What It Covers & How to Find Providers | Best Hospice',
    'home-care': 'Home Care: Costs, Coverage & Finding Providers | Best Hospice'
  };
  const title = titleMap[serviceKey] || `${service.name}: Guide, Eligibility, Costs & Providers`;
  const description = `Comprehensive ${service.name.toLowerCase()} guide covering who needs it, Medicare coverage, costs, and how to choose providers near you.`;
  const canonical = `${CANONICAL_DOMAIN}/${serviceKey}`;
  const breadcrumbItems = [
    { name: 'Home', url: `${CANONICAL_DOMAIN}/` },
    { name: service.name, url: canonical }
  ];
  const faqSchema = renderFAQSchema(service.faq || []);
  const body = `
    <div class="breadcrumb">
      <a href="/">Home</a><span>></span>
      ${service.name}
    </div>
    <section class="page-hero">
      <div class="hero-inner">
        <div class="hero-chip"><span class="hero-chip-dot"></span>Care Guide</div>
        <h1>${service.name}</h1>
        <p class="hero-sub">${fillTemplate(service.direct, { cityState: 'your area' })}</p>
        <div class="hero-btns">
          <a class="btn-primary" href="/search.html?care=${serviceKey.split('-')[0]}#search-form">Find matched providers now</a>
          <a class="btn-outline" href="/cities.html">Browse cities</a>
        </div>
        <div class="hero-trust">
          <div class="trust-pill">Provider directory</div>
          <div class="trust-pill">No family referral fees</div>
          <div class="trust-pill">Commission-free platform</div>
        </div>
      </div>
    </section>
    <main class="page-wrap" style="position:relative;z-index:0;">
      <div class="two-col">
        <div>
          <section class="content-section">
            <h2>${longGuide?.title || `${service.name} Guide`}</h2>
            ${(longGuide?.intro || []).map((paragraph) => `<p>${paragraph}</p>`).join('')}
          </section>
          ${serviceKey === 'hospice-care' ? renderDirectoryLookup() : ''}
          <section class="content-section">
            <h2>Find providers by state</h2>
            ${states.length
              ? `<div class="card-grid">
                  ${states
                    .map((s) => `<a class="card" href="${CANONICAL_DOMAIN}/${serviceKey}/${s}" style="text-decoration:none;"><h3>${stateNameMap[s] || s.toUpperCase()}</h3><p class="text-small">View providers and local resources</p></a>`)
                    .join('')}
                </div>`
              : '<p class="text-muted">We are adding coverage in new states. Check back soon.</p>'}
          </section>
          <section class="content-section">
            <h2>Cost & Coverage</h2>
            <p>${fillTemplate(service.cost, { stateName: 'your state' })}</p>
          </section>
          <section class="content-section">
            <h2>When to Choose ${service.name}</h2>
            <p>${service.eligibility}</p>
          </section>
          <section class="content-section">
            <h2>Local note</h2>
            <p>${service.localNotes ? fillTemplate(service.localNotes, { stateName: 'your state' }) : ''}</p>
          </section>
          ${(longGuide?.sections || [])
            .map(
              (section) => `
            <section class="content-section">
              <h2>${section.heading}</h2>
              ${(section.paragraphs || []).map((paragraph) => `<p>${paragraph}</p>`).join('')}
            </section>
          `
            )
            .join('')}
          <section class="content-section">
            <h2>Compare Hospice, Palliative, and Home Care</h2>
            ${renderComparisonTable()}
          </section>
          <section class="content-section">
            <h2>FAQs</h2>
            ${renderSimpleFaqItems(service.faq || [])}
          </section>
        </div>
        <aside class="page-sidebar">
          <section class="s-card featured">
            <h3>Need care now?</h3>
            <p>Ask for a callback from participating providers. Free for families.</p>
            <a class="btn-sidebar" href="/search.html?care=${serviceKey.split('-')[0]}#search-form">Start your search</a>
          </section>
          <section class="s-card">
            <h3>Quick links</h3>
            <ul class="link-list">
              <li><a href="/cities.html">Browse all cities<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M7 4l6 6-6 6"/></svg></a></li>
              <li><a href="/locations.html">Locations we serve<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M7 4l6 6-6 6"/></svg></a></li>
              <li><a href="/education.html">Education Hub<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M7 4l6 6-6 6"/></svg></a></li>
            </ul>
          </section>
          ${renderTrustBlock(serviceKey)}
        </aside>
      </div>
    </main>
  `;
  return renderPageHTML({ title, description, canonical, breadcrumbItems, body, faqSchema, providerSchemas: [] });
}

function renderProviderPage(provider) {
  provider = { ...provider, website: directoryWebsite(provider.website) };
  const slug = providerSlug(provider);
  const cityState = cityStateString(provider.city, provider.state);
  // Stored values are 'hospice' | 'palliative' | 'home'. This previously
  // compared against 'home-care'/'palliative-care', which never matched, so
  // every provider was described as a hospice and the city link pointed at a
  // nonexistent /home/... or /palliative/... route.
  const careType = normalizeCareType(provider.careType);

  // Care-type-specific content blocks
  const careLabel = careType === 'home' ? 'home care' : careType === 'palliative' ? 'palliative care' : 'hospice care';
  const careServiceList = careType === 'home'
    ? 'personal care assistance, bathing and grooming support, meal preparation, medication reminders, housekeeping, companionship, transportation, and respite care for family caregivers'
    : careType === 'palliative'
    ? 'symptom and pain management, care coordination, emotional and psychological support, social work services, chaplain services, and family counseling'
    : 'nursing visits, pain and symptom management, medication delivery, medical equipment, social work services, chaplain services, aide support, and bereavement counseling for the family';
  const careGoal = careType === 'home'
    ? 'helping individuals live safely and comfortably at home'
    : careType === 'palliative'
    ? 'improving quality of life for patients with serious illness at any stage'
    : 'providing comfort-focused end-of-life support to patients and their families';
  const cityServiceUrl = `${CANONICAL_DOMAIN}/${serviceKeyForCareType(careType)}/${slugify(provider.city)}-${(provider.state || '').toLowerCase()}`;

  const office = provider.address ? ' at ' + normalizeTusconText(provider.address) : '';
  const title = `${provider.name}${office} | ${careLabel.replace(/\b\w/g, c => c.toUpperCase())} in ${cityState}`;
  const description = `View contact information for ${provider.name}${office} in ${cityState}. Ask about ${careLabel}, availability and coverage.`;
  const canonical = `${CANONICAL_DOMAIN}/provider/${slug}`;
  const breadcrumbItems = [
    { name: 'Home', url: `${CANONICAL_DOMAIN}/` },
    { name: cityState, url: cityServiceUrl },
    { name: provider.name, url: canonical }
  ];
  const questions = [
    ['Which services are available?', `Ask ${provider.name} which services they offer at your address and when they could start.`],
    ['Does this listing confirm coverage?', 'A directory listing does not verify licensure, insurance acceptance or current availability. Ask the agency and your insurer about your specific plan and costs.'],
    ['How do I get started?', 'Contact the office directly to ask about this provider. A request through Best Hospice checks participating providers in your area and may reach multiple teams.']
  ];
  const faqSchema = renderFAQSchema(questions);

  const body = `
    <section class="card" style="padding:18px;">
      <h1 style="margin:0 0 6px;">${escapeHtml(provider.name)}</h1>
      <p style="margin:0 0 4px; color:var(--text-muted);">${careLabel.replace(/\b\w/g, c => c.toUpperCase())} · ${cityState}</p>
      ${provider.address ? `<p style="margin:0 0 10px;">${escapeHtml(provider.address)}, ${cityState}</p>` : `<p style="margin:0 0 10px;">${cityState}</p>`}
      <div style="display:flex; flex-wrap:wrap; gap:8px; margin-top:10px;">
        ${provider.phone ? `<a class="pill" href="tel:${provider.phone.replace(/\D/g,'')}">${escapeHtml(provider.phone)}</a>` : ''}
        ${provider.website ? `<a class="pill ghost-pill" href="${escapeHtml(provider.website)}" rel="nofollow noopener" target="_blank">Visit Website</a>` : ''}
        <a class="pill ghost-pill" href="/search.html?care=${careType}#search-form">Find More Providers</a>
      </div>
    </section>

    <section class="card" style="padding:18px; margin-top:14px;">
      <h2 style="margin:0 0 10px;">Questions for ${escapeHtml(provider.name)}</h2>
      <p style="margin:0 0 10px;">The goal of ${careLabel} is ${careGoal}. Ask which of these services are available at your address.</p>
      <p style="margin:0;">${careServiceList.charAt(0).toUpperCase() + careServiceList.slice(1)}.</p>
      ${renderPublicSurvey(provider.survey)}
    </section>

    <section class="card" style="padding:18px; margin-top:14px;">
      <h2 style="margin:0 0 10px;">Coverage area</h2>
      <p style="margin:0 0 10px;">${escapeHtml(provider.name)} has a listing in ${cityState}. Contact them directly to confirm whether they serve your specific location.</p>
      <a class="pill ghost-pill" href="${cityServiceUrl}">View all ${careLabel} providers in ${cityState}</a>
    </section>

    <section class="card" style="padding:18px; margin-top:14px;">
      <h2 style="margin:0 0 10px;">Frequently Asked Questions</h2>
      ${questions.map(([question, answer]) => `<details class="faq-item"><summary>${escapeHtml(question)}</summary><p>${escapeHtml(answer)}</p></details>`).join('')}
    </section>
    ${isPublicHospice(provider) ? renderDirectoryLookup() : ''}
    <section class="card" style="padding:18px; margin-top:14px; text-align:center;">
      <h2 style="margin:0 0 8px;">Would you like a call?</h2>
      <p>Request contact from participating providers in your area for free. A specific provider is not guaranteed.</p>
      <a href="/search.html?care=${careType}#search-form" class="button" style="font-size:1rem; padding:12px 28px;">Request a call</a>
    </section>
    ${renderTrustBlock(serviceKeyForCareType(careType))}
  `;
  return renderPageHTML({ title, description, canonical, breadcrumbItems, body, faqSchema, providerSchemas: [provider], noindex: true });
}
function toSubmittedBy(relationship) {
  if (relationship === 'me') return 'TheClient';
  if (relationship === 'loved-one') return 'A_Loved_One';
  if (relationship === 'spouse') return 'A_Loved_One';
  return 'Other';
}

function relationshipLabel(relationship) {
  if (relationship === 'me' || relationship === 'TheClient') return 'Myself';
  if (relationship === 'loved-one' || relationship === 'A_Loved_One') return 'Parent/Loved One';
  if (relationship === 'spouse') return 'Spouse';
  return 'Other';
}

app.get('/api/providers', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const providers = await prisma.provider.findMany({
    select: {
      id: true,
      name: true,
      email: true,
      secondaryContactEmail: true,
      phone: true,
      website: true,
      address: true,
      city: true,
      state: true,
      zip: true,
      lat: true,
      lon: true,
      serviceRadiusKm: true,
      serviceZipCodes: true,
      featured: true,
      planTier: true,
      careType: true,
      leadCount: true,
      createdAt: true,
      updatedAt: true
    }
  });
  res.json(providers);
});

const partnerCheckout = createCheckoutHandler({ prisma, stripe, isInternalProvider });
app.post('/api/providers/email/checkout', requireProviderAuth, partnerCheckout);
app.post('/api/providers/:id/checkout', requireProviderAuth, partnerCheckout);
app.post('/api/provider/billing', requireProviderAuth, partnerCheckout);

app.get('/api/config/turnstile', (_req, res) => {
  if (!TURNSTILE_SITE_KEY) return res.status(500).json({ error: 'Turnstile site key not configured' });
  res.json({ siteKey: TURNSTILE_SITE_KEY });
});

app.get('/api/geocode', async (req, res) => {
  const zip = String(req.query.zip || '').trim();
  if (!/^\d{5}$/.test(zip)) return res.status(400).json({ error: 'Invalid ZIP code' });
  try {
    const place = await geocodeZipCentroid(zip);
    if (!place) return res.status(502).json({ error: 'ZIP lookup temporarily unavailable. Please try again.' });
    res.json(place);
  } catch (err) {
    res.status(502).json({ error: 'Geocoding failed' });
  }
});

// A preview has no lead, waitlist, email or ad-conversion side effects.
// Use the same eligibility, ZIP/radius and location deduplication as the results flow.
app.post('/api/search/coverage-preview', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const zip = req.body?.zip;
  if (typeof zip !== 'string' || !/^\d{5}$/.test(zip)) return res.status(400).json({ error: 'Invalid ZIP' });
  try {
    const location = await resolveConsumerLocation(zip);
    if (!Number.isFinite(location.lat) || !Number.isFinite(location.lon)) {
      return res.status(503).json({ error: 'ZIP lookup unavailable' });
    }
    const candidates = await prisma.provider.findMany({
      where: { ...PUBLIC_PROVIDER_WHERE, ...CONSUMER_LEAD_ELIGIBLE_WHERE },
      orderBy: { name: 'asc' },
      select: { id:true, name:true, email:true, careType:true, lat:true, lon:true,
        serviceZipCodes:true, serviceRadiusKm:true }
    });
    let total = 0, hospice = 0;
    const locations = [];
    const seen = new Set();
    for (const provider of candidates) {
      if (!providerCoversLocation(provider, location)) continue;
      const key = [provider.name, provider.lat, provider.lon].join('-');
      if (seen.has(key)) continue;
      seen.add(key);
      if (!provider.id || !provider.email) continue;
      total++;
      if (matchesCareScope(provider, 'hospice')) hospice++;
      if (req.body.locations === true) {
        locations.push({id:provider.id, name:provider.name, careType:provider.careType});
      }
    }
    return res.json(req.body.locations === true ? {total, hospice, locations} : {total, hospice});
  } catch (_) {
    return res.status(503).json({error:'Coverage preview unavailable'});
  }
});

// Provider identity
app.get('/api/provider/me', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const planStatus = ctx.provider?.planStatus || 'active';
    res.json({
      ok: true,
      providerId: ctx.providerId,
      providerName: ctx.provider?.name || '',
      providerEmail: ctx.provider?.email || '',
      planStatus
    });
    await logAdminAction('provider_user', 'PROVIDER_AI_ACCOUNT', ctx.providerId, {}, hashIp(req.ip || ''));
  } catch (err) {
    console.error('Provider me failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/providers/secure', async (req, res) => {
  if (!hasAdminAccess(req, ['dash'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const providers = await prisma.provider.findMany();
  res.json(providers);
});

app.post('/api/providers', async (req, res) => {
  const token = req.headers['x-admin-token'];
  const adminIdentifier = getAdminSession(req)
    ? 'admin_session'
    : token === ADMIN_TOKEN_ADD
      ? 'add_token'
      : token === ADMIN_TOKEN_REMOVE
        ? 'remove_token'
        : 'unknown';
  if (!hasAdminAccess(req, ['add', 'remove'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const {
    name,
    address,
    city,
    state,
    zip,
    lat,
    lon,
    serviceRadiusKm,
    serviceRadiusMiles,
    serviceZipCodes,
    email,
    secondaryContactEmail,
    providerLoginEmail,
    phone,
    website,
    featured = false,
    planTier,
    careType,
    activelyHiring,
  } = req.body || {};
  if (!name || !address || !city || !state || !zip || !email) {
    return res.status(400).json({ error: 'Missing required fields (name, address, city, state, zip, email).' });
  }
  const radiusKmFromMiles = serviceRadiusMiles ? Number(serviceRadiusMiles) * 1.60934 : undefined;
  let latVal = lat !== undefined ? Number(lat) : undefined;
  let lonVal = lon !== undefined ? Number(lon) : undefined;
  const fullAddress = `${address}, ${city}, ${state} ${zip}`;
  if ((latVal === undefined || Number.isNaN(latVal) || lonVal === undefined || Number.isNaN(lonVal))) {
    try {
      const geo = await geocodeAddress(fullAddress);
      if (!geo) return res.status(400).json({ error: 'Could not geocode address. Please check address details.' });
      latVal = geo.lat;
      lonVal = geo.lon;
    } catch (err) {
      console.error('Geocode failed', err);
      return res.status(400).json({ error: 'Address lookup failed. Try again.' });
    }
  }
  try {
    const normalizedEmail = String(email).trim();
    const normalizedSecondaryEmail = String(secondaryContactEmail || '').trim() || null;
    const normalizedLoginEmail = String(providerLoginEmail || '').trim() || normalizedEmail;
    const provider = await prisma.provider.create({
      data: {
        id: uuid(),
        name,
        email: normalizedEmail,
        secondaryContactEmail: normalizedSecondaryEmail,
        providerLoginEmail: normalizedLoginEmail,
        phone: phone || '',
        website: website || '',
        address: fullAddress,
        city,
        state,
        zip,
        lat: latVal,
        lon: lonVal,
        serviceRadiusKm: radiusKmFromMiles !== undefined ? radiusKmFromMiles : Number(serviceRadiusKm) || 96.6,
        serviceZipCodes: zipCodesToStorage(serviceZipCodes),
        featured: Boolean(featured),
        activelyHiring: activelyHiring !== false,
        planTier: normalizePlanTier(planTier),
        careType: normalizeCareType(careType)
      }
    });
    await logAdminAction(adminIdentifier, 'PROVIDER_ADD', provider.id, { name: provider.name, email: provider.email }, hashIp(req.ip || ''));
    res.json({ ok: true, provider });
  } catch (err) {
    console.error('Create provider failed', err);
    res.status(500).json({ error: 'Create provider failed' });
  }
});

// Update provider (admin)
app.put('/api/providers/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['remove', 'dash'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const id = req.params.id;
  const {
    name,
    address,
    city,
    state,
    zip,
    lat,
    lon,
    serviceRadiusKm,
    serviceRadiusMiles,
    serviceZipCodes,
    email,
    secondaryContactEmail,
    providerLoginEmail,
    phone,
    website,
    featured,
    planTier,
    careType,
    activelyHiring
  } = req.body || {};
  const data = {};
  if (name !== undefined) data.name = String(name).trim();
  if (email !== undefined) data.email = String(email).trim();
  if (secondaryContactEmail !== undefined) {
    const normalizedSecondary = String(secondaryContactEmail || '').trim();
    data.secondaryContactEmail = normalizedSecondary || null;
  }
  if (providerLoginEmail !== undefined) {
    const normalizedLoginEmail = String(providerLoginEmail).trim();
    if (normalizedLoginEmail) {
      data.providerLoginEmail = normalizedLoginEmail;
    }
  }
  if (phone !== undefined) data.phone = String(phone).trim();
  if (website !== undefined) data.website = String(website).trim();
  if (address !== undefined || city !== undefined || state !== undefined || zip !== undefined) {
    const a = address !== undefined ? String(address).trim() : undefined;
    const c = city !== undefined ? String(city).trim() : undefined;
    const s = state !== undefined ? String(state).trim() : undefined;
    const z = zip !== undefined ? String(zip).trim() : undefined;
    if (a !== undefined && c !== undefined && s !== undefined && z !== undefined) {
      const suffix = `, ${c}, ${s} ${z}`;
      data.address = a.endsWith(suffix) ? a : `${a}${suffix}`;
      data.city = c;
      data.state = s;
      data.zip = z;
    }
  }
  if (lat !== undefined && lat !== '') {
    const n = Number(lat);
    if (!Number.isNaN(n)) data.lat = n;
  }
  if (lon !== undefined && lon !== '') {
    const n = Number(lon);
    if (!Number.isNaN(n)) data.lon = n;
  }
  if (serviceRadiusMiles !== undefined && serviceRadiusMiles !== '') {
    const n = Number(serviceRadiusMiles);
    if (!Number.isNaN(n) && n >= 0) data.serviceRadiusKm = n * 1.60934;
  } else if (serviceRadiusKm !== undefined && serviceRadiusKm !== '') {
    const n = Number(serviceRadiusKm);
    if (!Number.isNaN(n) && n >= 0) data.serviceRadiusKm = n;
  }
  if (serviceZipCodes !== undefined) {
    data.serviceZipCodes = zipCodesToStorage(serviceZipCodes);
  }
  if (featured !== undefined) data.featured = Boolean(featured);
  if (activelyHiring !== undefined) data.activelyHiring = activelyHiring !== false;
  if (planTier !== undefined && planTier !== '') data.planTier = normalizePlanTier(planTier);
  if (careType !== undefined && careType !== '') data.careType = normalizeCareType(careType);

  if (!Object.keys(data).length) return res.status(400).json({ error: 'No changes provided' });
  try {
    const provider = await prisma.provider.update({ where: { id }, data });
    res.json({ ok: true, provider });
  } catch (err) {
    console.error('Update provider failed', err);
    res.status(500).json({ error: 'Update provider failed' });
  }
});

app.delete('/api/providers/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['remove'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const id = req.params.id;
  try {
    const provider = await prisma.provider.findUnique({ where: { id } });
    if (!provider) return res.status(404).json({ error: 'Provider not found' });
    await prisma.$transaction([
      prisma.providerUser.updateMany({ where: { activeProviderId: id }, data: { activeProviderId: null } }),
      prisma.providerUserProvider.deleteMany({ where: { providerId: id } }),
      prisma.leadOutcomeEvent.deleteMany({ where: { leadOutcome: { providerId: id } } }),
      prisma.leadOutcome.deleteMany({ where: { providerId: id } }),
      prisma.leadNotification.deleteMany({ where: { providerId: id } }),
      prisma.providerImpression.deleteMany({ where: { providerId: id } }),
      prisma.provider.delete({ where: { id } })
    ]);
    await logAdminAction('remove_token', 'PROVIDER_REMOVE', id, { name: provider.name }, hashIp(req.ip || ''));
    res.json({ ok: true });
  } catch (err) {
    console.error('Remove failed', err);
    res.status(500).json({ error: 'Remove failed' });
  }
});

app.post('/api/notify', rateLimit, async (req, res) => {
  if (!EMAIL_ENABLED) return res.status(500).json({ error: 'Email not configured' });
  try {
    const { mode, leadId, zip, answers, providers, captchaToken, sessionId, attribution } = req.body || {};
    const scope = req.body?.careScope;
    const requestedCare = careScopeLabel(scope);
    if (!requestedCare) return res.status(400).json({error:'Select who may contact you.'});
    const normalizedSessionId = String(sessionId || '').trim().slice(0, 128) || null;
    const notifyMode = String(mode || 'initial').toLowerCase() === 'details' ? 'details' : 'initial';
    if (!zip || !answers || !Array.isArray(providers) || !providers.length) {
      return res.status(400).json({ error: 'Missing zip, answers, or providers list' });
    }
    if (notifyMode === 'initial') {
      const contactError = careContactError(answers.contactPhone, answers.contactEmail);
      if (contactError) return res.status(400).json({ error: contactError });
      if (typeof answers.timeline !== 'string' || !answers.timeline.trim()) {
        return res.status(400).json({ error: 'Missing timeline' });
      }
      answers.timeline = answers.timeline.trim();
      answers.contactPhone = answers.contactPhone.trim();
      answers.contactEmail = answers.contactEmail?.trim() || '';
    }
    if (notifyMode === 'initial' && captchaToken) {
      const captchaResult = await verifyTurnstile(captchaToken, req.ip);
      if (!captchaResult.success && !captchaResult.bypass) {
        return res.status(403).json({ error: 'Captcha verification failed.', details: captchaResult['error-codes'] || captchaResult.error });
      }
    }

    // CANDIDATES, not recipients. The browser tells us which providers it showed
    // the family; it does not get to decide who receives their information.
    const requestedIds = [...new Set(providers.map((p) => p && p.id).filter(Boolean))];
    if (!requestedIds.length) return res.status(400).json({ error: 'No providers to notify' });
    await ensureJobLeadTable();

    // ELIGIBILITY IS RE-DERIVED SERVER-SIDE, in two independent halves.
    //
    // Select only public providers with notifications enabled. The submitted
    // IDs can narrow this set. Payment and plan information never enter it.
    //
    // Every contact detail comes from these rows. The client-supplied email and
    // phone are no longer consulted at all.
    const candidates = await prisma.provider.findMany({
      where: { id: { in: requestedIds }, ...CONSUMER_LEAD_ELIGIBLE_WHERE },
      select: {
        id: true, name: true, email: true, secondaryContactEmail: true, phone: true,
        lat: true, lon: true, serviceRadiusKm: true, serviceZipCodes: true, careType: true
      }
    });

    // Geography, on the server, against the canonical coverage rule: a configured
    // serviceZipCodes list is exclusive, otherwise lat/lon within the clamped
    // consumer radius. A geocode failure leaves lat/lon null, which matches no
    // radius-mode provider - so an outage narrows the set and can never broadcast.
    //
    // Free eligibility is independent of service. Respect the family's narrower
    // selection after checking coverage, on both initial and optional requests.
    const consumerLocation = await resolveConsumerLocation(zip);
    const covered = candidates.filter((p) => providerCoversLocation(p, consumerLocation));
    const toList = covered.filter(p => matchesCareScope(p, scope));

    // No eligible provider covers this request.
    // Route the family into New Territory Outreach rather than failing on them:
    // they get a real response and it becomes a recruitment signal.
    if (!toList.length) {
      if (notifyMode === 'details') {
        return res.json({ ok: true, waitlisted: true, notified: 0 });
      }
      const wlZip = String(zip || '').trim();
      const wlEmail = String(answers?.contactEmail || '').trim() || 'Not provided';
      const wlPhone = String(answers?.contactPhone || '').trim() || 'Not provided';
      const wlTimeline = (scope && scope !== 'any' ? requestedCare + ' | ' : '') + (String(answers?.timeline || '').trim() || 'Not specified');
      try {
        await ensureWaitlistTable();
        await prisma.waitlistRequest.create({
          data: {
            id: uuid(),
            zip: wlZip,
            contactEmail: wlEmail,
            contactPhone: wlPhone,
            timeline: wlTimeline,
            ...coverageAttribution(attribution)
          }
        });
      } catch (wlErr) {
        console.error('Waitlist save failed for uncovered notify', wlErr);
        return res.status(500).json({ error: 'Could not save coverage request' });
      }
      try {
        await sendGenericEmail(
          'contact@besthospice.com',
          `Coverage request for ZIP ${wlZip} (no available providers)`,
          `<div style="font-family: Arial, Helvetica, sans-serif; line-height:1.6; color:#222;">
             <p>A client at zipcode ${wlZip} requested care, but no eligible provider matched this request.</p>
             <p><strong>Client Email:</strong> ${wlEmail}<br />
             <strong>Client Phone:</strong> ${wlPhone}<br />
             <strong>When Care Is Needed:</strong> ${wlTimeline}</p>
             <p>This has been added to New Territory Outreach.</p>
           </div>`
        );
      } catch (mailErr) {
        console.error('Coverage-gap email failed', mailErr);
      }
      await logAdminAction(
        'system', 'NOTIFY_NO_AVAILABLE_PROVIDERS', wlZip,
        { requested: requestedIds.length, flagEligible: candidates.length, excluded: requestedIds.length,
          geocoded: consumerLocation.lat != null },
        hashIp(req.ip || '')
      );
      return res.json({ ok: true, waitlisted: true, notified: 0 });
    }

    // Compare with the same missing-email value that is persisted on a phone-only request.
    if (notifyMode === 'initial') {
      const existing = await prisma.lead.findFirst({
        where: {
          clientEmail: { equals: answers.contactEmail || 'Not provided', mode: 'insensitive' },
          clientPhone: answers.contactPhone,
          careDays: answers.timeline,
          zip,
          createdAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) }
        },
        select: { id: true }
      });
      if (existing) {
        return res.json({ ok: true, deduplicated: true });
      }
    }

    let requestSubmittedBy = toSubmittedBy(answers.relationship);
    let careDays = answers.timeline || 'Not specified';
    let careTimes = 'Not specified';
    let careDaysAndTimes = `Timeline: ${careDays}`;
    let services = Array.isArray(answers.services) && answers.services.length ? answers.services : [];
    let careTypeSelections = scope && scope !== 'any' ? [requestedCare] : Array.isArray(answers.careType) && answers.careType.length ? answers.careType : [];
    let servicePayload = [...services, ...careTypeSelections.map((c) => `Care Type: ${c}`)];
    let funding = answers.funding || 'Not specified';
    let otherDetails = answers.moreDetails || '';
    let clientEmail = answers.contactEmail || 'Not provided';
    let clientPhone = answers.contactPhone || 'Not provided';
    let clientFirst = answers.fullName?.first || '';
    let clientLast = answers.fullName?.last || '';
    let clientName = buildClientName(clientFirst, clientLast);
    let whoNeedsCare = relationshipLabel(answers.relationship || requestSubmittedBy);
    let careTypeText = careTypeSelections.join(', ') || 'Not sure';
    let additionalNotes = otherDetails || 'Not provided';

    let lead;
    if (notifyMode === 'details') {
      if (!leadId) return res.status(400).json({ error: 'Missing leadId for details mode' });
      const existingLead = await prisma.lead.findUnique({ where: { id: leadId } });
      if (!existingLead) return res.status(404).json({ error: 'Lead not found' });
      lead = existingLead;

      requestSubmittedBy = toSubmittedBy(answers.relationship) || existingLead.submittedBy || 'Other';
      careDays = answers.timeline || existingLead.careDays || 'Not specified';
      careTimes = existingLead.careTimes || 'Not specified';
      careDaysAndTimes = `Timeline: ${careDays}`;
      clientEmail = answers.contactEmail || existingLead.clientEmail || 'Not provided';
      clientPhone = answers.contactPhone || existingLead.clientPhone || 'Not provided';
      clientFirst = answers.fullName?.first || existingLead.firstName || '';
      clientLast = answers.fullName?.last || existingLead.lastName || '';
      clientName = buildClientName(clientFirst, clientLast);
      whoNeedsCare = relationshipLabel(answers.relationship || requestSubmittedBy);
      careTypeSelections = Array.isArray(answers.careType) && answers.careType.length ? answers.careType : [];
      careTypeText = careTypeSelections.join(', ') || 'Not sure';
      additionalNotes = answers.moreDetails || 'Not provided';
      services = Array.isArray(answers.services) ? answers.services : [];
      servicePayload = [...services, ...careTypeSelections.map((c) => `Care Type: ${c}`)];

      const mergedServices = [
        existingLead.services || '',
        whoNeedsCare ? `Who needs care: ${whoNeedsCare}` : '',
        careTypeText ? `Care Type: ${careTypeText}` : '',
        additionalNotes ? `Additional notes: ${additionalNotes}` : ''
      ].filter(Boolean).join('; ');

      await prisma.lead.update({
        where: { id: lead.id },
        data: {
          submittedBy: requestSubmittedBy,
          careDays,
          services: mergedServices,
          clientEmail,
          clientPhone,
          firstName: clientFirst || null,
          lastName: clientLast || null
        }
      });
      if (normalizedSessionId) {
        await ensureLeadSessionColumn();
        await prisma.$executeRawUnsafe(
          `UPDATE "Lead" SET "sessionId" = COALESCE("sessionId", $1) WHERE id = $2`,
          normalizedSessionId,
          lead.id
        );
      }
      // Optional details belong to the original request. Preserve its sources.
    } else {
      lead = await prisma.lead.create({
        data: {
          id: uuid(),
          zip,
          submittedBy: requestSubmittedBy,
          careDays,
          careTimes,
          services: `Initial lead request; Timeline: ${careDays}`,
          clientEmail,
          clientPhone,
          firstName: clientFirst || null,
          lastName: clientLast || null
        }
      });
      if (normalizedSessionId) {
        await ensureLeadSessionColumn();
        await prisma.$executeRawUnsafe(
          `UPDATE "Lead" SET "sessionId" = $1 WHERE id = $2`,
          normalizedSessionId,
          lead.id
        );
      }
      await saveLeadAttribution(lead.id, attribution);

      const impressionData = toList
        .filter((p) => !!p.id)
        .map((p) => ({
          id: uuid(),
          providerId: p.id,
          leadId: lead.id,
          zip
        }));
      if (impressionData.length) await prisma.providerImpression.createMany({ data: impressionData });
    }

    // toList rows came straight from the database above, so no second lookup is
    // needed and no client-supplied contact detail is ever used.
    // One immediate queue time for every matched location.
    const notifyAt = new Date();
    const jobs = toList
      .map((p) => {
      const recipientEmails = uniqueEmails([
        String(p.email || '').trim(),
        String(p.secondaryContactEmail || '').trim()
      ]);
      if (!recipientEmails.length) return null;
      return {
        id: uuid(),
        leadId: lead.id,
        providerId: p.id,
        runAt: notifyAt,
        status: 'pending',
        payload: {
          clientZip: zip,
          notificationType: notifyMode,
          ...(notifyMode === 'details' ? {
            additionalDetailsCompleted: Boolean(
              typeof answers.relationship === 'string' && answers.relationship.trim() &&
              Array.isArray(answers.careType) && answers.careType.some(c => typeof c === 'string' && c.trim())
            )
          } : {}),
          timeline: careDays,
          providerCount: toList.length,
          requestSubmittedBy,
          careDaysAndTimes,
          services: servicePayload,
          funding,
          otherDetails,
          clientEmail,
          clientPhone,
          clientName,
          whoNeedsCare,
          careType: careTypeText,
          additionalNotes,
          providerEmail: recipientEmails[0],
          providerEmails: recipientEmails,
          providerPhone: p.phone || ''
        }
      };
    })
      .filter(Boolean);

    if (jobs.length) {
      await prisma.notificationJob.createMany({ data: jobs });
      if (notifyMode === 'initial') {
        const uniqueProviderIds = Array.from(new Set(jobs.map((j) => j.providerId).filter(Boolean)));
        if (uniqueProviderIds.length) {
          const now = new Date();
          const leadOutcomesData = uniqueProviderIds.map((providerId) => ({
            id: uuid(),
            leadId: lead.id,
            providerId,
            status: 'new',
            lastStatusChangedAt: now
          }));
          await prisma.leadOutcome.createMany({ data: leadOutcomesData, skipDuplicates: true });

          const createdOutcomes = await prisma.leadOutcome.findMany({
            where: { leadId: lead.id, providerId: { in: uniqueProviderIds } },
            select: { id: true }
          });
          if (createdOutcomes.length) {
            await prisma.leadOutcomeEvent.createMany({
              data: createdOutcomes.map((o) => ({
                id: uuid(),
                leadOutcomeId: o.id,
                fromStatus: null,
                toStatus: 'new',
                changedBy: 'system',
                changedAt: now
              }))
            });
          }

          if (LEAD_STATUS_NUDGE_ENABLED) {
            const nudgeJobs = jobs.map((j) => ({
              id: uuid(),
              leadId: j.leadId,
              providerId: j.providerId,
              runAt: new Date(Date.now() + LEAD_STATUS_NUDGE_DELAY_MS),
              status: 'pending',
              payload: {
                ...j.payload,
                jobType: 'lead_status_nudge'
              }
            }));
            await prisma.notificationJob.createMany({ data: nudgeJobs });
          }
        }
      }
    }

    // `notified` is the authoritative count of providers the SERVER found eligible,
    // reported on every branch (0 on the waitlisted paths) so the page never has to
    // guess. `sent` is kept for backward compatibility with anything reading it.
    res.json({ ok: true, queued: true, sent: jobs.length, notified: jobs.length, leadId: lead.id, mode: notifyMode });
  } catch (err) {
    console.error('Notify failed', err);
    res.status(500).json({ error: 'Notify failed' });
  }
});

// New Territory Outreach. A family reaching this form has been told no provider
// is available near them and is asking Best Hospice to retain their request and
// follow up, so THE DATABASE RECORD IS THE COMMITMENT - an operational record,
// not optional analytics.
//
// Email is only a notification side effect and must never gate persistence.
// Previously EMAIL_ENABLED being off, absent credentials or a SendGrid outage
// each discarded the request entirely, and the row itself was written
// fire-and-forget after the response, so a family could be told "we will notify
// you" with nothing stored anywhere.
//
// Order is therefore: validate -> persist (awaited) -> respond -> notify.
app.post('/api/waitlist/notify', rateLimit, async (req, res) => {
  const { zip, timeline, contactEmail, contactPhone } = req.body || {};

  // Exactly the format the client guarantees: search-results.js refuses to start
  // the flow unless the ZIP matches /^\d{5}$/. The previous loose `\d{5}` search
  // with an 'unknown' fallback could persist a row whose zip was not a ZIP,
  // which is useless for follow-up and worse than no row at all.
  //
  // Only a string or a number is coerced. Without the type check `["85001"]`
  // would pass, because Array.prototype.toString joins a single element to
  // exactly "85001" - the right ZIP, but by accident, and the field contract is
  // a string. A JSON number is still accepted because 85001 is genuinely the
  // same ZIP; a number that lost a leading zero fails the pattern below, which
  // is the outcome we want.
  const safeZip = (typeof zip === 'string' || typeof zip === 'number')
    ? String(zip).trim()
    : '';
  if (!/^\d{5}$/.test(safeZip)) {
    return res.status(400).json({ error: 'A valid 5-digit ZIP code is required' });
  }
  const contactError = careContactError(contactPhone, contactEmail);
  if (contactError) return res.status(400).json({ error: contactError });
  const safeTimeline = String(timeline || '').trim() || 'Not specified';
  const safeContactEmail = String(contactEmail || '').trim() || 'Not provided';
  const safeContactPhone = contactPhone.trim();

  // 1. PERSIST FIRST, AWAITED. If this fails the consumer is told so and NO
  //    email is sent, because nothing has actually been retained. ensureWaitlistTable
  //    is idempotent (memoised CREATE TABLE IF NOT EXISTS) and is awaited here so a
  //    failure fails closed rather than detaching the write.
  try {
    await ensureWaitlistTable();
    await prisma.waitlistRequest.create({
      data: {
        id: uuid(),
        zip: safeZip,
        contactEmail: safeContactEmail || null,
        contactPhone: safeContactPhone || null,
        timeline: safeTimeline || null,
        ...coverageAttribution(req.body?.attribution)
      }
    });
  } catch (err) {
    console.error('WaitlistRequest persistence failed', err);
    return res.status(500).json({ error: 'Could not submit notification request' });
  }

  // 2. The commitment is recorded, so answer the family now instead of making
  //    them wait on a third-party email round trip.
  res.json({ ok: true });

  // 3. Notify, best effort, AFTER responding - the same shape as
  //    /api/provider/me, which also finishes async work after res.json(). The
  //    rejection handler is mandatory: an unhandled rejection would take the
  //    process down, and an email failure must neither reach the consumer nor
  //    remove the row already persisted.
  if (!EMAIL_ENABLED) {
    console.warn('Waitlist request stored; notification email is not configured', safeZip);
    return;
  }
  const html = `
      <div style="font-family: Arial, Helvetica, sans-serif; line-height:1.6; color:#222;">
        <p>A client at zipcode ${safeZip} has requested care but is unable to get in touch because no providers are nearby.</p>
        <p><strong>Client Email:</strong> ${safeContactEmail}<br />
        <strong>Client Phone:</strong> ${safeContactPhone}<br />
        <strong>When Care Is Needed:</strong> ${safeTimeline}</p>
        <p>We are working on their behalf to find care as soon as possible.</p>
        <p>Thank you for your time and we are here for you and your family.</p>
        <p><em>Because your loved ones deserve the best, period.</em></p>
      </div>
    `;
  sendGenericEmail('contact@besthospice.com', `Coverage request for ZIP ${safeZip}`, html)
    .catch((err) => console.error('Waitlist notification email failed; request is stored', err));
});

app.post('/api/analytics/event', async (req, res) => {
  try {
    const ua = String(req.headers['user-agent'] || '');
    if (/bot|spider|crawl|preview|facebookexternalhit|headless|lighthouse/i.test(ua)) {
      return res.json({ ok: true, skipped: 'bot' });
    }
    const viewerId = String(req.body?.viewerId || '').trim().slice(0, 128);
    const sessionId = String(req.body?.sessionId || '').trim().slice(0, 128);
    const eventType = String(req.body?.eventType || '').trim().toLowerCase().slice(0, 64);
    const pathName = String(req.body?.path || '').trim().slice(0, 255);
    const referrer = String(req.body?.referrer || '').trim().slice(0, 512) || null;
    const durationMsRaw = Number(req.body?.durationMs);
    const scrollDepthRaw = Number(req.body?.scrollDepth);
    const eventValue = String(req.body?.eventValue || '').trim().slice(0, 255) || null;
    const metadata = req.body?.metadata && typeof req.body.metadata === 'object' ? req.body.metadata : null;

    if (!viewerId || !sessionId || !eventType || !pathName) {
      return res.status(400).json({ error: 'Missing analytics fields' });
    }

    const allowedEvents = new Set([
      'page_view',
      'page_exit',
      'click',
      'scroll',
      'care_form_view', 'care_form_start', 'care_form_invalid', 'care_call_tap', 'google_ad_arrival',
      'care_field_edit', 'care_field_error',
      'care_pilot_view', 'care_zip_check', 'care_zip_result', 'care_zip_empty', 'care_zip_error', 'care_callback_start',
      'coverage_saved', 'care_matched', 'care_duplicate', 'care_request_error',
      'ads_tag_queued', 'ads_tag_callback', 'ads_tag_error',
      'form_submit_initial',
      'form_submit_details',
      'search_results_loaded',
      'consent_granted',
      'consent_declined'
    ]);
    if (!allowedEvents.has(eventType)) {
      return res.status(400).json({ error: 'Unsupported event type' });
    }
    if (['care_field_edit','care_field_error'].includes(eventType) &&
        (metadata || !['area','timing','phone','permission','optional'].includes(eventValue))) {
      return res.status(400).json({ error: 'Unknown form step' });
    }

    const durationMs = Number.isFinite(durationMsRaw) && durationMsRaw >= 0 ? Math.round(durationMsRaw) : null;
    const scrollDepth = Number.isFinite(scrollDepthRaw)
      ? Math.max(0, Math.min(100, Math.round(scrollDepthRaw)))
      : null;
    const metadataJson = metadata ? JSON.stringify(metadata).slice(0, 4000) : null;

    await ensureWebsiteEventsTable();
    await prisma.$executeRawUnsafe(
      `INSERT INTO website_events
        (id, viewer_id, session_id, event_type, path, referrer, duration_ms, scroll_depth, event_value, metadata_json, user_agent, ip_hash, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW())`,
      uuid(),
      viewerId,
      sessionId,
      eventType,
      pathName,
      referrer,
      durationMs,
      scrollDepth,
      eventValue,
      metadataJson,
      ua.slice(0, 1024) || null,
      hashIp(req.ip || '')
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('Analytics event ingest failed', err);
    res.status(500).json({ error: 'Could not ingest analytics event' });
  }
});

app.get('/api/newsletter/issues', async (req, res) => {
  try {
    const schedule = await loadNewsletterSchedule(prisma);
    res.json({ issues: schedule.issues || [] });
  } catch (err) {
    console.error('Newsletter issues list failed', err);
    res.json({ issues: [] });
  }
});

// Disposable-mailbox domains. The newsletter form already has a honeypot, but
// the bots reaching this list skip it, so block throwaway domains outright.
const DISPOSABLE_EMAIL_DOMAINS = new Set([
  'mailinator.com', 'tempmail.io', 'tempmail.com', 'temp-mail.org', 'guerrillamail.com',
  'guerrillamail.net', 'guerrillamail.org', 'sharklasers.com', 'grr.la', 'spam4.me',
  '10minutemail.com', '10minutemail.net', 'yopmail.com', 'yopmail.fr', 'throwawaymail.com',
  'trashmail.com', 'trashmail.de', 'dispostable.com', 'maildrop.cc', 'mailnesia.com',
  'getnada.com', 'nada.email', 'inboxbear.com', 'fakeinbox.com', 'mytemp.email',
  'emailondeck.com', 'moakt.com', 'mohmal.com', 'tempinbox.com', 'discard.email',
  'mailcatch.com', 'spambog.com', 'anonbox.net', 'e4ward.com', 'jetable.org',
  'mailexpire.com', 'spamgourmet.com', 'incognitomail.com', 'tempr.email', 'burnermail.io'
]);

const isDisposableEmail = (email) => {
  const domain = String(email || '').split('@')[1] || '';
  if (!domain) return false;
  const lower = domain.toLowerCase();
  if (DISPOSABLE_EMAIL_DOMAINS.has(lower)) return true;
  // Also catch subdomains of a blocked domain, e.g. mail.mailinator.com
  return Array.from(DISPOSABLE_EMAIL_DOMAINS).some((d) => lower.endsWith('.' + d));
};

app.post('/api/newsletter/subscribe', rateLimit, async (req, res) => {
  if (req.body?.website) return res.json({ ok: true, message: 'Subscribed successfully.' });
  try {
    const name = String(req.body?.name || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!name) return res.status(400).json({ error: 'Name is required' });
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'Valid email is required' });
    }
    // Answer as though it worked, the same way the honeypot does, so a bot gets
    // no signal about why it failed.
    if (isDisposableEmail(email)) {
      console.warn(`Newsletter signup blocked (disposable domain): ${email}`);
      return res.json({ ok: true, message: 'Subscribed successfully.' });
    }
    await ensureNewsletterSubscribersTable();
    await prisma.$executeRawUnsafe(
      `INSERT INTO newsletter_subscribers (id, name, email, source, created_at, updated_at)
       VALUES ($1, $2, $3, $4, NOW(), NOW())
       ON CONFLICT (email) DO UPDATE
       SET name = EXCLUDED.name,
           source = EXCLUDED.source,
           updated_at = NOW()`,
      uuid(),
      name,
      email,
      'newsletter-index'
    );
    res.json({ ok: true, message: 'Subscribed successfully.' });
  } catch (err) {
    console.error('Newsletter subscribe failed', err);
    res.status(500).json({ error: 'Could not subscribe right now' });
  }
});

app.get('/api/admin/newsletter/subscribers', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    await ensureNewsletterSubscribersTable();
    const rows = await prisma.$queryRawUnsafe(
      `SELECT id, name, email, created_at FROM newsletter_subscribers ORDER BY created_at DESC`
    );
    res.json({ subscribers: rows });
  } catch (err) {
    console.error('Failed to fetch newsletter subscribers', err);
    res.status(500).json({ error: 'Could not fetch subscribers' });
  }
});

app.delete('/api/admin/newsletter/subscribers/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const id = String(req.params.id || '').trim();
  if (!id) return res.status(400).json({ error: 'Missing id' });
  try {
    await ensureNewsletterSubscribersTable();
    const rows = await prisma.$queryRawUnsafe(
      `SELECT id, email FROM newsletter_subscribers WHERE id = $1`, id
    );
    if (!rows.length) return res.status(404).json({ error: 'Subscriber not found' });
    await prisma.$executeRawUnsafe(`DELETE FROM newsletter_subscribers WHERE id = $1`, id);
    await logAdminAction(
      getAdminSession(req)?.email || 'admin_token',
      'NEWSLETTER_SUBSCRIBER_DELETE',
      id,
      { email: rows[0].email },
      hashIp(req.ip || '')
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('Failed to delete newsletter subscriber', err);
    res.status(500).json({ error: 'Could not delete subscriber' });
  }
});

// POST /api/admin/newsletter/subscribers/bulk-delete — remove many at once.
// A POST rather than DELETE so the id list travels in a body that every proxy
// and fetch implementation handles predictably.
app.post('/api/admin/newsletter/subscribers/bulk-delete', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const ids = Array.isArray(req.body?.ids)
    ? req.body.ids.map((x) => String(x || '').trim()).filter(Boolean)
    : [];
  const confirmation = String(req.body?.confirmation || '').trim();

  if (!ids.length) return res.status(400).json({ error: 'No subscriber ids supplied' });
  if (ids.length > 5000) return res.status(400).json({ error: 'Too many ids in one request' });

  // Deleting the whole list is easy to do by accident, so require the phrase.
  try {
    await ensureNewsletterSubscribersTable();
    const totalRows = await prisma.$queryRawUnsafe(`SELECT COUNT(*)::int AS n FROM newsletter_subscribers`);
    const total = Number(totalRows?.[0]?.n || 0);
    if (total > 0 && ids.length >= total && confirmation !== 'DELETE ALL SUBSCRIBERS') {
      return res.status(400).json({
        error: 'That would delete every subscriber. Type DELETE ALL SUBSCRIBERS to confirm.',
        requiresConfirmation: true,
        total
      });
    }

    const found = await prisma.$queryRawUnsafe(
      `SELECT id, email FROM newsletter_subscribers WHERE id = ANY($1::text[])`, ids
    );
    if (!found.length) return res.status(404).json({ error: 'None of those subscribers exist' });

    await prisma.$executeRawUnsafe(
      `DELETE FROM newsletter_subscribers WHERE id = ANY($1::text[])`, ids
    );

    await logAdminAction(
      getAdminSession(req)?.email || 'admin_token',
      'NEWSLETTER_SUBSCRIBER_BULK_DELETE',
      `${found.length} subscribers`,
      { deleted: found.length, requested: ids.length, emails: found.slice(0, 50).map((r) => r.email) },
      hashIp(req.ip || '')
    );

    res.json({ ok: true, deleted: found.length, requested: ids.length });
  } catch (err) {
    console.error('Bulk subscriber delete failed', err);
    res.status(500).json({ error: 'Could not delete subscribers' });
  }
});

app.post('/api/admin/newsletter/send-now', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    await logAdminAction(
      getAdminSession(req)?.email || 'admin_token',
      'NEWSLETTER_MANUAL_SEND',
      'pipeline',
      { triggeredAt: new Date().toISOString() },
      hashIp(req.ip || '')
    );
    const result = await runNewsletterPipeline(prisma, { force: true });
    res.json({ ok: true, ...result });
  } catch (err) {
    console.error('Newsletter pipeline failed', err);
    res.status(500).json({ error: err.message || 'Pipeline failed' });
  }
});

app.get('/api/admin/main/analytics', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    const fromRaw = String(req.query.from || '').trim();
    const toRaw = String(req.query.to || '').trim();
    const from = fromRaw ? new Date(`${fromRaw}T00:00:00.000Z`) : new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const to = toRaw ? new Date(`${toRaw}T23:59:59.999Z`) : new Date();
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) {
      return res.status(400).json({ error: 'Invalid date range' });
    }

    const hasLeadOutcomeModel = Boolean(prisma.leadOutcome && typeof prisma.leadOutcome.findMany === 'function');
    const [totalLeadsAllTime, leadsRange, allTimeLeadsForHours, allTimeSentNotifications, allLeadOutcomes] = await Promise.all([
      prisma.lead.count(),
      prisma.lead.findMany({
        where: { createdAt: { gte: from, lte: to } },
        orderBy: { createdAt: 'desc' },
        select: {
          id: true,
          zip: true,
          createdAt: true,
          submittedBy: true,
          services: true,
          clientEmail: true,
          clientPhone: true,
          firstName: true,
          lastName: true
        }
      }),
      prisma.lead.findMany({
        select: { createdAt: true }
      }),
      prisma.leadNotification.findMany({
        where: { status: 'sent' },
        select: {
          providerId: true,
          leadId: true,
          provider: {
            select: {
              id: true,
              name: true,
              phone: true,
              email: true,
              providerLoginEmail: true
            }
          }
        }
      }),
      hasLeadOutcomeModel
        ? prisma.leadOutcome.findMany({
            include: {
              provider: {
                select: {
                  id: true,
                  name: true,
                  state: true,
                  careType: true
                }
              },
              lead: {
                select: {
                  id: true,
                  createdAt: true,
                  services: true,
                  zip: true
                }
              }
            }
          })
        : Promise.resolve([])
    ]);

    const leadIds = leadsRange.map((l) => l.id);
    const notificationsRange = leadIds.length
      ? await prisma.leadNotification.count({ where: { leadId: { in: leadIds }, status: 'sent' } })
      : 0;
    const impressionsRange = leadIds.length
      ? await prisma.providerImpression.count({ where: { leadId: { in: leadIds } } })
      : 0;
    const sentJobsRange = leadIds.length
      ? await prisma.notificationJob.findMany({
          where: { leadId: { in: leadIds }, status: 'sent' },
          select: { payload: true }
        })
      : [];
    let initialEmailsSentInRange = 0;
    let additionalEmailsSentInRange = 0;
    sentJobsRange.forEach((job) => {
      const mode = String(job?.payload?.notificationType || 'initial').toLowerCase();
      if (mode === 'details' || mode === 'additional') additionalEmailsSentInRange += 1;
      else initialEmailsSentInRange += 1;
    });
    if (!sentJobsRange.length && notificationsRange > 0) {
      initialEmailsSentInRange = notificationsRange;
      additionalEmailsSentInRange = 0;
    }

    const timelineMap = new Map();
    const careTypeMap = { hospice: 0, palliative: 0, home: 0, notSure: 0 };
    const submittedByMap = { TheClient: 0, A_Loved_One: 0, Other: 0 };
    const zipCountMap = new Map();

    const parseCareTypes = (servicesText) => {
      const lower = String(servicesText || '').toLowerCase();
      const hits = new Set();
      if (lower.includes('care type: hospice')) hits.add('hospice');
      if (lower.includes('care type: palliative')) hits.add('palliative');
      if (lower.includes('care type: home')) hits.add('home');
      if (!hits.size) {
        if (lower.includes('hospice')) hits.add('hospice');
        if (lower.includes('palliative')) hits.add('palliative');
        if (lower.includes('home care') || lower.includes('homecare')) hits.add('home');
      }
      if (!hits.size) hits.add('notSure');
      return Array.from(hits);
    };

    leadsRange.forEach((lead) => {
      const day = new Date(lead.createdAt).toISOString().slice(0, 10);
      timelineMap.set(day, (timelineMap.get(day) || 0) + 1);
      const careTypes = parseCareTypes(lead.services);
      careTypes.forEach((key) => {
        if (key === 'notSure') careTypeMap.notSure += 1;
        else careTypeMap[key] += 1;
      });
      const submittedBy = lead.submittedBy || 'Other';
      if (submittedByMap[submittedBy] == null) submittedByMap.Other += 1;
      else submittedByMap[submittedBy] += 1;
      const zip = String(lead.zip || '').trim();
      if (zip) zipCountMap.set(zip, (zipCountMap.get(zip) || 0) + 1);
    });

    const notifsForCentroid = leadIds.length
      ? await prisma.leadNotification.findMany({
          where: { leadId: { in: leadIds } },
          select: {
            leadId: true,
            sentAt: true,
            createdAt: true,
            lead: { select: { zip: true } },
            provider: { select: { lat: true, lon: true } }
          }
        })
      : [];
    const clientNeedTimesAllTime = Array.from({ length: 48 }, (_, slot) => ({ slot, count: 0 }));
    const clientNeedDaysAllTime = [
      { day: 'Sun', count: 0 },
      { day: 'Mon', count: 0 },
      { day: 'Tue', count: 0 },
      { day: 'Wed', count: 0 },
      { day: 'Thu', count: 0 },
      { day: 'Fri', count: 0 },
      { day: 'Sat', count: 0 }
    ];
    allTimeLeadsForHours.forEach((row) => {
      const slot = getEasternHalfHourSlot(row.createdAt);
      if (slot >= 0 && slot <= 47) clientNeedTimesAllTime[slot].count += 1;
      const weekdayIdx = getEasternWeekdayIndex(row.createdAt);
      if (weekdayIdx >= 0 && weekdayIdx <= 6) clientNeedDaysAllTime[weekdayIdx].count += 1;
    });

    const providerClientMap = new Map();
    allTimeSentNotifications.forEach((row) => {
      if (!row.providerId) return;
      const providerName = row.provider?.name || 'Unknown provider';
      const current = providerClientMap.get(row.providerId) || {
        providerId: row.providerId,
        providerName,
        providerPhone: row.provider?.phone || '',
        providerEmail: row.provider?.email || '',
        providerLoginEmail: row.provider?.providerLoginEmail || '',
        leadIds: new Set()
      };
      if (!current.providerPhone && row.provider?.phone) current.providerPhone = row.provider.phone;
      if (!current.providerEmail && row.provider?.email) current.providerEmail = row.provider.email;
      if (!current.providerLoginEmail && row.provider?.providerLoginEmail) current.providerLoginEmail = row.provider.providerLoginEmail;
      if (row.leadId) current.leadIds.add(row.leadId);
      providerClientMap.set(row.providerId, current);
    });
    const providerClientRanking = Array.from(providerClientMap.values())
      .map((entry) => ({
        providerId: entry.providerId,
        providerName: entry.providerName,
        providerPhone: entry.providerPhone || '',
        providerEmail: entry.providerEmail || '',
        providerLoginEmail: entry.providerLoginEmail || '',
        clientsGenerated: entry.leadIds.size
      }))
      .sort((a, b) => {
        if (b.clientsGenerated !== a.clientsGenerated) return b.clientsGenerated - a.clientsGenerated;
        return a.providerName.localeCompare(b.providerName);
      });

    const providerOutcomeMap = new Map();
    const admitByCareType = {};
    const admitByGeography = {};
    const staleNoUpdateLeads = [];
    let totalFirstContactHours = 0;
    let totalFirstContactCount = 0;
    const noUpdateCutoff = Date.now() - (7 * 24 * 60 * 60 * 1000);

    const parsePrimaryCareType = (servicesText) => {
      const lower = String(servicesText || '').toLowerCase();
      if (lower.includes('care type: hospice')) return 'Hospice';
      if (lower.includes('care type: palliative')) return 'Palliative';
      if (lower.includes('care type: home')) return 'Home Care';
      if (lower.includes('hospice')) return 'Hospice';
      if (lower.includes('palliative')) return 'Palliative';
      if (lower.includes('home')) return 'Home Care';
      return 'Not sure';
    };

    allLeadOutcomes.forEach((row) => {
      const providerId = row.providerId;
      const providerName = row.provider?.name || 'Unknown provider';
      const providerState = row.provider?.state || 'Unknown';
      const status = normalizeLeadOutcomeStatus(row.status) || 'new';
      const current = providerOutcomeMap.get(providerId) || {
        providerId,
        providerName,
        total: 0,
        admitted: 0
      };
      current.total += 1;
      if (status === 'admitted') current.admitted += 1;
      providerOutcomeMap.set(providerId, current);

      const careTypeLabel = parsePrimaryCareType(row.lead?.services);
      if (!admitByCareType[careTypeLabel]) admitByCareType[careTypeLabel] = { total: 0, admitted: 0 };
      admitByCareType[careTypeLabel].total += 1;
      if (status === 'admitted') admitByCareType[careTypeLabel].admitted += 1;

      if (!admitByGeography[providerState]) admitByGeography[providerState] = { total: 0, admitted: 0 };
      admitByGeography[providerState].total += 1;
      if (status === 'admitted') admitByGeography[providerState].admitted += 1;

      if (row.firstResponseAt && row.lead?.createdAt) {
        const hours = (new Date(row.firstResponseAt).getTime() - new Date(row.lead.createdAt).getTime()) / (1000 * 60 * 60);
        if (Number.isFinite(hours) && hours >= 0) {
          totalFirstContactHours += hours;
          totalFirstContactCount += 1;
        }
      }

      if (status === 'new' && row.lead?.createdAt && new Date(row.lead.createdAt).getTime() <= noUpdateCutoff) {
        staleNoUpdateLeads.push({
          leadId: row.leadId,
          providerId: row.providerId,
          providerName,
          providerState,
          zip: row.lead.zip || '',
          createdAt: row.lead.createdAt,
          ageDays: Math.floor((Date.now() - new Date(row.lead.createdAt).getTime()) / (1000 * 60 * 60 * 24))
        });
      }
    });

    const conversionByProvider = Array.from(providerOutcomeMap.values())
      .map((row) => ({
        providerId: row.providerId,
        providerName: row.providerName,
        leads: row.total,
        admitted: row.admitted,
        conversionRatePct: row.total ? Number(((row.admitted / row.total) * 100).toFixed(1)) : 0
      }))
      .sort((a, b) => {
        if (b.conversionRatePct !== a.conversionRatePct) return b.conversionRatePct - a.conversionRatePct;
        return b.leads - a.leads;
      });

    const admitRateByCareType = Object.entries(admitByCareType)
      .map(([label, row]) => ({
        label,
        leads: row.total,
        admitted: row.admitted,
        admitRatePct: row.total ? Number(((row.admitted / row.total) * 100).toFixed(1)) : 0
      }))
      .sort((a, b) => b.admitRatePct - a.admitRatePct);

    const admitRateByGeography = Object.entries(admitByGeography)
      .map(([state, row]) => ({
        geography: state,
        leads: row.total,
        admitted: row.admitted,
        admitRatePct: row.total ? Number(((row.admitted / row.total) * 100).toFixed(1)) : 0
      }))
      .sort((a, b) => b.admitRatePct - a.admitRatePct);

    const avgTimeToFirstContactHours = totalFirstContactCount
      ? Number((totalFirstContactHours / totalFirstContactCount).toFixed(2))
      : null;

    const aggregateHeatPoints = (rows = []) => {
      const leadCentroidMap = new Map();
      for (const row of rows) {
        const zip = String(row?.lead?.zip || row?.zip || '').trim();
        const lat = Number(row?.provider?.lat);
        const lon = Number(row?.provider?.lon);
        if (!zip || !Number.isFinite(lat) || !Number.isFinite(lon)) continue;
        const curr = leadCentroidMap.get(row.leadId) || { zip, count: 0, lat: 0, lon: 0 };
        curr.count += 1;
        curr.lat += lat;
        curr.lon += lon;
        leadCentroidMap.set(row.leadId, curr);
      }

      const heatZipMap = new Map();
      for (const cent of leadCentroidMap.values()) {
        if (!cent.count) continue;
        const key = String(cent.zip || '').trim();
        const curr = heatZipMap.get(key) || { zip: key, count: 0, latAcc: 0, lonAcc: 0, n: 0 };
        curr.count += 1;
        curr.latAcc += (cent.lat / cent.count);
        curr.lonAcc += (cent.lon / cent.count);
        curr.n += 1;
        heatZipMap.set(key, curr);
      }

      return Array.from(heatZipMap.values())
        .map((z) => ({
          zip: z.zip,
          count: z.count,
          lat: z.latAcc / z.n,
          lon: z.lonAcc / z.n
        }))
        .filter((z) => Number.isFinite(z.lat) && Number.isFinite(z.lon));
    };

    let heatPoints = aggregateHeatPoints(notifsForCentroid);
    if (!heatPoints.length && leadIds.length) {
      const impressionRows = await prisma.providerImpression.findMany({
        where: { leadId: { in: leadIds } },
        select: {
          leadId: true,
          lead: { select: { zip: true } },
          provider: { select: { lat: true, lon: true } }
        }
      });
      heatPoints = aggregateHeatPoints(impressionRows);
    }
    if (!heatPoints.length) {
      const leadZipsInRange = Array.from(new Set(
        leadsRange
          .map((l) => String(l.zip || '').trim())
          .filter(Boolean)
      ));
      if (leadZipsInRange.length) {
        const impressionRowsByZip = await prisma.providerImpression.findMany({
          where: {
            zip: { in: leadZipsInRange },
            createdAt: { gte: from, lte: to }
          },
          select: {
            zip: true,
            provider: { select: { lat: true, lon: true } }
          }
        });
        heatPoints = aggregateHeatPoints(impressionRowsByZip);
      }
    }

    const timeline = Array.from(timelineMap.entries())
      .map(([date, count]) => ({ date, count }))
      .sort((a, b) => a.date.localeCompare(b.date));

    const topZips = Array.from(zipCountMap.entries())
      .map(([zip, count]) => ({ zip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 15);

    const recentLeadRows = leadsRange.slice(0, 200);
    const recentLeadIds = recentLeadRows.map((l) => l.id);
    const notificationRows = recentLeadIds.length
      ? await prisma.leadNotification.findMany({
          where: { leadId: { in: recentLeadIds } },
          orderBy: [{ createdAt: 'asc' }],
          select: {
            leadId: true,
            status: true,
            sentAt: true,
            createdAt: true,
            errorMessage: true,
            provider: {
              select: {
                id: true,
                name: true,
                email: true,
                phone: true,
                city: true,
                state: true
              }
            }
          }
        })
      : [];
    const recentOutcomes = recentLeadIds.length && hasLeadOutcomeModel
      ? await prisma.leadOutcome.findMany({
          where: { leadId: { in: recentLeadIds } },
          select: {
            leadId: true,
            providerId: true,
            status: true,
            lastStatusChangedAt: true,
            firstResponseAt: true
          }
        })
      : [];
    const outcomeByLeadProvider = new Map(
      recentOutcomes.map((o) => [`${o.leadId}|${o.providerId}`, o])
    );
    const notificationsByLeadId = new Map();
    notificationRows.forEach((n) => {
      const arr = notificationsByLeadId.get(n.leadId) || [];
      const outcomeKey = `${n.leadId}|${n.provider?.id || ''}`;
      const outcome = outcomeByLeadProvider.get(outcomeKey);
      const outcomeStatus = normalizeLeadOutcomeStatus(outcome?.status) || 'new';
      arr.push({
        status: n.status || 'unknown',
        sentAt: n.sentAt || n.createdAt,
        errorMessage: n.errorMessage || '',
        outcomeStatus,
        outcomeStatusLabel: leadOutcomeLabel(outcomeStatus),
        outcomeUpdatedAt: outcome?.lastStatusChangedAt || null,
        firstResponseAt: outcome?.firstResponseAt || null,
        provider: n.provider
          ? {
              id: n.provider.id,
              name: n.provider.name || 'Unknown provider',
              email: n.provider.email || '',
              phone: n.provider.phone || '',
              city: n.provider.city || '',
              state: n.provider.state || ''
            }
          : null
      });
      notificationsByLeadId.set(n.leadId, arr);
    });

    const recentLeads = recentLeadRows.map((l) => ({
      id: l.id,
      createdAt: l.createdAt,
      zip: l.zip,
      submittedBy: l.submittedBy,
      services: l.services || '',
      clientName: buildClientName(l.firstName, l.lastName),
      clientEmail: l.clientEmail || '',
      clientPhone: l.clientPhone || '',
      notifications: notificationsByLeadId.get(l.id) || []
    }));
    staleNoUpdateLeads.sort((a, b) => b.ageDays - a.ageDays);

    // LeadOutcome rows are per lead+provider, so collapse to one row per lead
    // and keep how many providers were notified about it.
    const staleNoUpdateByLead = [];
    const staleSeen = new Map();
    staleNoUpdateLeads.forEach((row) => {
      const existing = staleSeen.get(row.leadId);
      if (existing) {
        existing.providerCount += 1;
        return;
      }
      const entry = { ...row, providerCount: 1 };
      staleSeen.set(row.leadId, entry);
      staleNoUpdateByLead.push(entry);
    });

    let uniqueViewersInRange = 0;
    let uniqueViewersAllTime = 0;
    let pageViewsInRange = 0;
    let sessionsInRange = 0;
    let pagesPerSession = 0;
    let avgEngagementSeconds = 0;
    let avgScrollDepthPct = 0;
    let eventCounts = {};
    let topPages = [];
    let topReferrers = [];
    let websiteAccessTimesEt = Array.from({ length: 48 }, (_, slot) => ({ slot, count: 0 }));
    let websiteAccessDaysEt = [
      { day: 'Sun', count: 0 },
      { day: 'Mon', count: 0 },
      { day: 'Tue', count: 0 },
      { day: 'Wed', count: 0 },
      { day: 'Thu', count: 0 },
      { day: 'Fri', count: 0 },
      { day: 'Sat', count: 0 }
    ];
    let websiteEngagementByDate = [];
    try {
      await ensureWebsiteEventsTable();
      const [
        uniqueViewersRangeRows,
        uniqueViewersAllRows,
        pageViewsRangeRows,
        sessionsRangeRows,
        avgEngagementRows,
        avgScrollRows,
        topPagesRows,
        topReferrersRows,
        eventCountsRows,
        accessTimesRows,
        accessDaysRows,
        engagementByDateRows
      ] = await Promise.all([
        prisma.$queryRaw`SELECT COUNT(DISTINCT viewer_id)::bigint AS count FROM website_events WHERE created_at >= ${from} AND created_at <= ${to}`,
        prisma.$queryRaw`SELECT COUNT(DISTINCT viewer_id)::bigint AS count FROM website_events`,
        prisma.$queryRaw`SELECT COUNT(*)::bigint AS count FROM website_events WHERE event_type = 'page_view' AND created_at >= ${from} AND created_at <= ${to}`,
        prisma.$queryRaw`SELECT COUNT(DISTINCT session_id)::bigint AS count FROM website_events WHERE created_at >= ${from} AND created_at <= ${to}`,
        prisma.$queryRaw`SELECT AVG(duration_ms)::float AS avg_ms FROM website_events WHERE event_type = 'page_exit' AND duration_ms IS NOT NULL AND created_at >= ${from} AND created_at <= ${to}`,
        prisma.$queryRaw`SELECT AVG(max_scroll)::float AS avg_scroll FROM (SELECT session_id, MAX(COALESCE(scroll_depth, 0))::float AS max_scroll FROM website_events WHERE created_at >= ${from} AND created_at <= ${to} GROUP BY session_id) t`,
        prisma.$queryRaw`SELECT path, COUNT(*)::bigint AS views FROM website_events WHERE event_type = 'page_view' AND created_at >= ${from} AND created_at <= ${to} GROUP BY path ORDER BY views DESC LIMIT 12`,
        prisma.$queryRaw`SELECT COALESCE(NULLIF(referrer, ''), '(direct)') AS referrer, COUNT(*)::bigint AS views FROM website_events WHERE event_type = 'page_view' AND created_at >= ${from} AND created_at <= ${to} GROUP BY referrer ORDER BY views DESC LIMIT 8`,
        prisma.$queryRaw`SELECT event_type, COUNT(*)::bigint AS total FROM website_events WHERE created_at >= ${from} AND created_at <= ${to} GROUP BY event_type`,
        prisma.$queryRaw`SELECT ((EXTRACT(HOUR FROM (created_at AT TIME ZONE 'America/New_York'))::int * 2) + (EXTRACT(MINUTE FROM (created_at AT TIME ZONE 'America/New_York'))::int / 30))::int AS slot, COUNT(*)::bigint AS total FROM website_events WHERE event_type = 'page_view' AND created_at >= ${from} AND created_at <= ${to} GROUP BY slot ORDER BY slot ASC`,
        prisma.$queryRaw`SELECT EXTRACT(DOW FROM (created_at AT TIME ZONE 'America/New_York'))::int AS dow, COUNT(*)::bigint AS total FROM website_events WHERE event_type = 'page_view' AND created_at >= ${from} AND created_at <= ${to} GROUP BY dow ORDER BY dow ASC`,
        prisma.$queryRaw`SELECT TO_CHAR((created_at AT TIME ZONE 'America/New_York')::date, 'YYYY-MM-DD') AS day, SUM(CASE WHEN event_type = 'page_view' THEN 1 ELSE 0 END)::bigint AS page_views, COUNT(DISTINCT session_id)::bigint AS sessions, AVG(CASE WHEN event_type = 'page_exit' AND duration_ms IS NOT NULL THEN duration_ms END)::float AS avg_ms FROM website_events WHERE created_at >= ${from} AND created_at <= ${to} GROUP BY (created_at AT TIME ZONE 'America/New_York')::date ORDER BY day ASC`
      ]);

      uniqueViewersInRange = Number(uniqueViewersRangeRows?.[0]?.count || 0);
      uniqueViewersAllTime = Number(uniqueViewersAllRows?.[0]?.count || 0);
      pageViewsInRange = Number(pageViewsRangeRows?.[0]?.count || 0);
      sessionsInRange = Number(sessionsRangeRows?.[0]?.count || 0);
      const avgEngagementMs = Number(avgEngagementRows?.[0]?.avg_ms || 0);
      const avgMaxScrollDepth = Number(avgScrollRows?.[0]?.avg_scroll || 0);
      eventCounts = (eventCountsRows || []).reduce((acc, row) => {
        const key = String(row.event_type || '');
        acc[key] = Number(row.total || 0);
        return acc;
      }, {});
      topPages = (topPagesRows || []).map((row) => ({
        path: String(row.path || '/'),
        views: Number(row.views || 0)
      }));
      topReferrers = (topReferrersRows || []).map((row) => ({
        referrer: String(row.referrer || '(direct)'),
        views: Number(row.views || 0)
      }));
      const slotCounts = Array.from({ length: 48 }, () => 0);
      (accessTimesRows || []).forEach((row) => {
        const slot = Number(row.slot);
        if (Number.isInteger(slot) && slot >= 0 && slot < 48) {
          slotCounts[slot] = Number(row.total || 0);
        }
      });
      websiteAccessTimesEt = slotCounts.map((count, slot) => ({ slot, count }));
      const dayCounts = Array.from({ length: 7 }, () => 0);
      (accessDaysRows || []).forEach((row) => {
        const dow = Number(row.dow);
        if (Number.isInteger(dow) && dow >= 0 && dow <= 6) {
          dayCounts[dow] = Number(row.total || 0);
        }
      });
      websiteAccessDaysEt = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map((day, idx) => ({
        day,
        count: dayCounts[idx]
      }));
      websiteEngagementByDate = (engagementByDateRows || []).map((row) => {
        const avgMs = Number(row.avg_ms || 0);
        return {
          date: String(row.day || ''),
          pageViews: Number(row.page_views || 0),
          sessions: Number(row.sessions || 0),
          avgEngagementSeconds: Number.isFinite(avgMs) ? Number((avgMs / 1000).toFixed(1)) : 0
        };
      });
      pagesPerSession = sessionsInRange ? Number((pageViewsInRange / sessionsInRange).toFixed(2)) : 0;
      avgEngagementSeconds = Number((avgEngagementMs / 1000).toFixed(1));
      avgScrollDepthPct = Number(avgMaxScrollDepth.toFixed(1));
    } catch (webAnalyticsErr) {
      console.error('Website analytics query failed (continuing with lead analytics)', webAnalyticsErr?.message || webAnalyticsErr);
    }

    // Admin-confirmed admit rates (uses adminStatus on Lead, not provider-reported LeadOutcome)
    let confirmedAdmitsAllTime = 0;
    let adminConversionByProvider = [];
    const adminAdmitByCareType = {};
    const adminAdmitByGeography = {};
    try {
      await ensureLeadAdminStatusColumns();
      const [allLeadsForRates, allLeadsForTotal] = await Promise.all([
        prisma.$queryRawUnsafe(`
          SELECT l.id, l.services, l."adminStatus", l."adminProviderId", p.state AS "providerState"
          FROM "Lead" l
          LEFT JOIN "Provider" p ON p.id = l."adminProviderId"
        `),
        prisma.$queryRawUnsafe(`SELECT id, services, zip FROM "Lead"`)
      ]);
      confirmedAdmitsAllTime = allLeadsForRates.filter(r => r.adminStatus === 'admitted').length;
      // Build totals per care type and geography from ALL leads
      allLeadsForTotal.forEach(l => {
        const ct = parsePrimaryCareType(l.services);
        if (!adminAdmitByCareType[ct]) adminAdmitByCareType[ct] = { total: 0, admitted: 0 };
        adminAdmitByCareType[ct].total += 1;
      });
      // Add admitted counts
      allLeadsForRates.filter(r => r.adminStatus === 'admitted').forEach(l => {
        const ct = parsePrimaryCareType(l.services);
        if (adminAdmitByCareType[ct]) adminAdmitByCareType[ct].admitted += 1;
        const geo = l.providerState || 'Unknown';
        if (!adminAdmitByGeography[geo]) adminAdmitByGeography[geo] = { total: 0, admitted: 0 };
        adminAdmitByGeography[geo].admitted += 1;
      });
      // Geography totals: use all leads, match state from any sent notification
      const notifStateRows = await prisma.$queryRawUnsafe(`
        SELECT DISTINCT ln."leadId", p.state
        FROM "LeadNotification" ln
        JOIN "Provider" p ON p.id = ln."providerId"
        WHERE ln.status = 'sent'
      `);
      const leadStateMap = new Map();
      notifStateRows.forEach(r => { if (!leadStateMap.has(r.leadId)) leadStateMap.set(r.leadId, r.state); });
      allLeadsForTotal.forEach(l => {
        const geo = leadStateMap.get(l.id) || 'Unknown';
        if (!adminAdmitByGeography[geo]) adminAdmitByGeography[geo] = { total: 0, admitted: 0 };
        adminAdmitByGeography[geo].total += 1;
      });

      // Conversion by provider: leads sent to each provider vs admin-confirmed admits for that provider
      const providerLeadCounts = new Map();
      allTimeSentNotifications.forEach(n => {
        if (!n.providerId) return;
        const name = n.provider?.name || 'Unknown';
        const cur = providerLeadCounts.get(n.providerId) || { providerId: n.providerId, providerName: name, leadIds: new Set(), admitted: 0 };
        cur.leadIds.add(n.leadId);
        providerLeadCounts.set(n.providerId, cur);
      });
      allLeadsForRates.filter(r => r.adminStatus === 'admitted' && r.adminProviderId).forEach(l => {
        const entry = providerLeadCounts.get(l.adminProviderId);
        if (entry) entry.admitted += 1;
      });
      adminConversionByProvider = Array.from(providerLeadCounts.values())
        .map(row => ({
          providerId: row.providerId,
          providerName: row.providerName,
          leads: row.leadIds.size,
          admitted: row.admitted,
          conversionRatePct: row.leadIds.size ? Number(((row.admitted / row.leadIds.size) * 100).toFixed(1)) : 0
        }))
        .sort((a, b) => b.conversionRatePct - a.conversionRatePct || b.leads - a.leads);
    } catch (admitErr) {
      console.error('Admin admit rate calc failed (continuing)', admitErr?.message || admitErr);
    }

    const adminAdmitRateByCareType = Object.entries(adminAdmitByCareType)
      .map(([label, row]) => ({ label, leads: row.total, admitted: row.admitted, admitRatePct: row.total ? Number(((row.admitted / row.total) * 100).toFixed(1)) : 0 }))
      .sort((a, b) => b.admitted - a.admitted || b.leads - a.leads);

    const adminAdmitRateByGeography = Object.entries(adminAdmitByGeography)
      .filter(([geo]) => geo !== 'Unknown' || adminAdmitByGeography[geo]?.total > 0)
      .map(([geography, row]) => ({ geography, leads: row.total, admitted: row.admitted, admitRatePct: row.total ? Number(((row.admitted / row.total) * 100).toFixed(1)) : 0 }))
      .sort((a, b) => b.admitted - a.admitted || b.leads - a.leads);

    let dischargeReferralsAllTime = 0;
    let dischargeReferralsInRange = 0;
    try {
      await ensureDischargeReferralTable();
      const [drAllTime, drInRange] = await Promise.all([
        prisma.$queryRawUnsafe(`SELECT COUNT(*)::int AS count FROM "DischargeReferral"`),
        prisma.$queryRawUnsafe(`SELECT COUNT(*)::int AS count FROM "DischargeReferral" WHERE submitted_at >= $1 AND submitted_at <= $2`, from, to)
      ]);
      dischargeReferralsAllTime = Number(drAllTime?.[0]?.count || 0);
      dischargeReferralsInRange = Number(drInRange?.[0]?.count || 0);
    } catch (drErr) {
      console.error('Discharge referral count failed (continuing)', drErr?.message || drErr);
    }

    res.json({
      ok: true,
      from: from.toISOString().slice(0, 10),
      to: to.toISOString().slice(0, 10),
      totals: {
        leadsAllTime: totalLeadsAllTime,
        leadsInRange: leadsRange.length,
        notificationsSentInRange: notificationsRange,
        initialEmailsSentInRange,
        additionalEmailsSentInRange,
        impressionsInRange: impressionsRange,
        avgNotificationsPerLead: leadsRange.length ? Number((notificationsRange / leadsRange.length).toFixed(2)) : 0,
        avgTimeToFirstContactHours,
        noUpdateLeadsCount: staleNoUpdateByLead.length,
        uniqueViewersInRange,
        uniqueViewersAllTime,
        pageViewsInRange,
        sessionsInRange,
        pagesPerSession,
        avgEngagementSeconds,
        avgScrollDepthPct,
        dischargeReferralsAllTime,
        dischargeReferralsInRange,
        confirmedAdmitsAllTime
      },
      breakdowns: {
        careTypes: careTypeMap,
        submittedBy: submittedByMap,
        topZips,
        clientNeedTimesAllTime,
        clientNeedDaysAllTime,
        providerClientRanking,
        conversionByProvider: adminConversionByProvider.length ? adminConversionByProvider : conversionByProvider,
        admitRateByCareType: adminAdmitRateByCareType,
        admitRateByGeography: adminAdmitRateByGeography,
        noUpdateLeads: staleNoUpdateByLead,
        topPages,
        topReferrers,
        websiteAccessTimesEt,
        websiteAccessDaysEt,
        websiteEngagementByDate,
        webEventCounts: eventCounts
      },
      timeline,
      heatPoints,
      recentLeads
    });
  } catch (err) {
    console.error('Admin main analytics failed', err);
    res.status(500).json({ error: 'Failed to load analytics' });
  }
});

app.get('/api/admin/main/verify', (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  res.json({ ok: true });
});

// Accounting labels only. Manual referral pauses live in Notifications.
app.patch('/api/admin/provider-billing-mode/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  const mode = String(req.body?.mode || '').trim().toLowerCase();
  if (!['free', 'billed'].includes(mode)) {
    return res.status(400).json({ error: 'Choose free or billed. Use Notifications to pause care requests.' });
  }
  try {
    await ensureProviderStripeColumns();
    await prisma.$executeRawUnsafe(
      `UPDATE "Provider" SET "billingMode" = $1 WHERE "id" = $2`,
      mode, req.params.id
    );
    await logAdminAction(
      'admin', 'PROVIDER_BILLING_MODE', req.params.id,
      { mode }, hashIp(req.ip || '')
    );
    res.json({ ok: true, mode });
  } catch (err) {
    console.error('Provider billing mode update failed', err);
    res.status(500).json({ error: 'Could not update billing mode.' });
  }
});

// Lead attribution rollup. Answers: how many leads came from organic vs ads,
// which landing pages produce inquiries, which campaigns produce inquiries.
app.get('/api/admin/main/attribution', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    await ensureLeadAttributionColumns();
    const fromRaw = String(req.query.from || '').trim();
    const toRaw = String(req.query.to || '').trim();
    const from = fromRaw ? new Date(`${fromRaw}T00:00:00.000Z`) : new Date(Date.now() - 90 * 24 * 60 * 60 * 1000);
    const to = toRaw ? new Date(`${toRaw}T23:59:59.999Z`) : new Date();
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) {
      return res.status(400).json({ error: 'Invalid date range' });
    }

    const [byFirst, byLast, landing, campaigns, totals, coverage] = await Promise.all([
      prisma.$queryRaw`
        SELECT COALESCE("firstChannel", 'unattributed') AS channel, COUNT(*)::int AS leads
        FROM "Lead" WHERE "createdAt" >= ${from} AND "createdAt" <= ${to}
        GROUP BY 1 ORDER BY leads DESC`,
      prisma.$queryRaw`
        SELECT COALESCE("lastChannel", 'unattributed') AS channel, COUNT(*)::int AS leads
        FROM "Lead" WHERE "createdAt" >= ${from} AND "createdAt" <= ${to}
        GROUP BY 1 ORDER BY leads DESC`,
      prisma.$queryRaw`
        SELECT COALESCE(split_part(split_part("firstLandingPage", '?', 1), '#', 1), '(unknown)') AS landing_page,
               COALESCE("firstChannel", 'unattributed') AS channel,
               COUNT(*)::int AS leads
        FROM "Lead" WHERE "createdAt" >= ${from} AND "createdAt" <= ${to}
        GROUP BY 1, 2 ORDER BY leads DESC LIMIT 40`,
      prisma.$queryRaw`
        SELECT "firstCampaign" AS campaign,
               COALESCE("firstSource", '(none)') AS source,
               COALESCE("firstMedium", '(none)') AS medium,
               COUNT(*)::int AS leads
        FROM "Lead"
        WHERE "createdAt" >= ${from} AND "createdAt" <= ${to} AND "firstCampaign" IS NOT NULL
        GROUP BY 1, 2, 3 ORDER BY leads DESC LIMIT 30`,
      prisma.$queryRaw`
        SELECT COUNT(*)::int AS total,
               COUNT("firstChannel")::int AS attributed
        FROM "Lead" WHERE "createdAt" >= ${from} AND "createdAt" <= ${to}`,
      prisma.$queryRaw`
        SELECT COALESCE("firstChannel", 'unattributed') AS first_channel,
               COALESCE("lastChannel", 'unattributed') AS last_channel,
               COALESCE("firstLandingPage", '(unknown)') AS landing_page,
               COUNT(*)::int AS requests
        FROM "WaitlistRequest" WHERE "createdAt" >= ${from} AND "createdAt" <= ${to}
        GROUP BY 1, 2, 3 ORDER BY requests DESC, 1, 2, 3`
    ]);

    const t = totals?.[0] || { total: 0, attributed: 0 };
    res.json({
      ok: true,
      from: from.toISOString().slice(0, 10),
      to: to.toISOString().slice(0, 10),
      totals: {
        leads: Number(t.total || 0),
        attributed: Number(t.attributed || 0),
        // Leads created before attribution shipped have no data and are counted
        // separately rather than being lumped in with direct.
        preAttribution: Number(t.total || 0) - Number(t.attributed || 0)
      },
      coverage,
      byFirstTouch: byFirst,
      byLastTouch: byLast,
      landingPages: landing,
      campaigns
    });
  } catch (err) {
    console.error('Attribution rollup failed', err);
    res.status(500).json({ error: 'Could not load attribution data.' });
  }
});

// Read-only subscription roster for admin: who is actually paying.
app.get('/api/admin/main/subscriptions', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    await ensureProviderStripeColumns();
    const rows = await prisma.$queryRaw`
      SELECT id, name, email, "planTier", "subscriptionStatus",
             "currentPeriodEnd", "stripeCustomerId", "stripeSubscriptionId",
             "billingMode", "receiveClientLeads", "internalRole", "subscriptionMonthlyCents"
      FROM "Provider"
      ORDER BY name ASC
    `;

    const providers = rows.map((r) => {
      const state = subscriptionBannerState(r.subscriptionStatus);
      const tier = normalizePlanTier(r.planTier);
      const billing = providerBillingState(r);
      return {
        id: r.id,
        name: r.name,
        email: r.email || '',
        planTier: tier,
        monthlyRate: Number(r.subscriptionMonthlyCents) > 0
          ? Number(r.subscriptionMonthlyCents) / 100
          : PROVIDER_MONTHLY_RATE,
        status: r.subscriptionStatus || null,
        state,
        currentPeriodEnd: r.currentPeriodEnd || null,
        hasStripeCustomer: Boolean(r.stripeCustomerId),
        hasSubscription: Boolean(r.stripeSubscriptionId),
        billingMode: String(r.billingMode || 'free').toLowerCase(),
        billingState: billing.state,
        billingLabel: billing.label,
        notificationsOn: r.receiveClientLeads === true,
        leadsAllowed: r.internalRole == null && r.receiveClientLeads === true
      };
    });

    const paying = providers.filter((p) => p.state === 'on');
    const atRisk = providers.filter((p) => p.state === 'warn');
    const off = providers.filter((p) => p.state === 'off');

    res.json({
      ok: true,
      totals: {
        providers: providers.length,
        paying: paying.length,
        atRisk: atRisk.length,
        off: off.length,
        freeVersion: providers.filter((p) => p.billingState === 'free').length,
        switchedOff: providers.filter((p) => !p.notificationsOn).length,
        // Committed monthly revenue from providers Stripe reports as paying.
        monthlyRecurring: paying.reduce((sum, p) => sum + p.monthlyRate, 0)
      },
      providers
    });
  } catch (err) {
    console.error('Admin subscriptions failed', err);
    res.status(500).json({ error: 'Failed to load subscriptions' });
  }
});

app.get('/api/admin/funnel-stats', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    await ensureWebsiteEventsTable();
    await ensureLeadAdminStatusColumns();

    const fromRaw = String(req.query.from || '').trim();
    const toRaw = String(req.query.to || '').trim();
    const from = fromRaw ? new Date(`${fromRaw}T00:00:00.000Z`) : new Date(Date.now() - 90 * 24 * 60 * 60 * 1000);
    const to = toRaw ? new Date(`${toRaw}T23:59:59.999Z`) : new Date();
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) {
      return res.status(400).json({ error: 'Invalid date range' });
    }

    await ensureLeadAttributionColumns();
    const firstDay = from.toISOString().slice(0,10);
    const lastDay = to.toISOString().slice(0,10);
    // The date picker and the Monday week boundary should use the same zone,
    // including daylight saving transitions. Lead.createdAt stores UTC without a zone.
    const [bounds] = await prisma.$queryRaw`
      SELECT ${firstDay}::date::timestamp AT TIME ZONE 'America/New_York' AS lo,
             (${lastDay}::date + 1)::timestamp AT TIME ZONE 'America/New_York' AS hi`;
    const landings = ensureLandingTable().then(() => prisma.$queryRaw`
      SELECT day::text AS day, page, responses FROM ad_landing_totals
      WHERE day BETWEEN ${firstDay}::date AND ${lastDay}::date
      ORDER BY day DESC, responses DESC, page`).catch(() => null);
    // One row per session/week. A retry, refresh or second button tap must not
    // inflate the number of people observed at each step.
    const [eventRows, leadRows] = await Promise.all([
      prisma.$queryRaw`
        WITH visits AS (
          SELECT TO_CHAR(date_trunc('week', created_at AT TIME ZONE 'America/New_York'), 'YYYY-MM-DD') AS week_start,
                 session_id, COUNT(*) FILTER (WHERE event_type = 'page_view')::int AS views,
                 BOOL_OR(event_type = 'google_ad_arrival') AS paid,
                 BOOL_OR(event_type = 'care_form_view') AS opened,
                 BOOL_OR(event_type = 'care_pilot_view' AND RTRIM(path,'/') = '/hospice-care/phoenix-az') AS phoenix,
                 BOOL_OR(event_type = 'care_pilot_view' AND RTRIM(path,'/') = '/hospice-care/tucson-az') AS tucson,
                 COUNT(DISTINCT RTRIM(path,'/')) FILTER (WHERE event_type IN ('care_form_view','form_submit_initial')) AS form_paths,
                 BOOL_OR(event_type = 'care_zip_check') AS zip_check,
                 BOOL_OR(event_type = 'care_zip_result') AS zip_result,
                 BOOL_OR(event_type = 'care_zip_empty') AS zip_empty,
                 BOOL_OR(event_type = 'care_zip_error') AS zip_error,
                 BOOL_OR(event_type = 'care_callback_start') AS callback_start,
                 ARRAY_AGG(DISTINCT event_value) FILTER (WHERE event_type = 'care_field_edit') AS edits,
                 ARRAY_AGG(DISTINCT event_value) FILTER (WHERE event_type = 'care_field_error') AS issues,
                 BOOL_OR(event_type = 'care_form_invalid') AS invalid,
                 BOOL_OR(event_type = 'care_form_view' AND event_value = 'city') AS city_form,
                 BOOL_OR(event_type = 'care_form_view' AND event_value = 'standalone') AS standalone_form,
                 BOOL_OR(event_type = 'care_form_start') AS started,
                 BOOL_OR(event_type = 'form_submit_initial') AS submitted,
                 BOOL_OR(event_type = 'care_matched') AS matched,
                 BOOL_OR(event_type = 'coverage_saved') AS coverage,
                 BOOL_OR(event_type = 'care_duplicate') AS duplicate,
                 BOOL_OR(event_type = 'care_request_error') AS failed,
                 BOOL_OR(event_type = 'care_call_tap') AS tapped,
                 BOOL_OR(event_type = 'form_submit_details') AS details,
                 BOOL_OR(event_type = 'ads_tag_queued') AS tagged,
                 BOOL_OR(event_type = 'ads_tag_callback') AS callback,
                 BOOL_OR(event_type = 'ads_tag_error') AS blocked
          FROM website_events
          WHERE created_at >= ${bounds.lo} AND created_at < ${bounds.hi}
          GROUP BY 1, session_id
        )
        SELECT week_start, paid,
          CASE WHEN opened AND form_paths = 1 AND phoenix AND NOT tucson THEN 'phoenix'
               WHEN opened AND form_paths = 1 AND tucson AND NOT phoenix THEN 'tucson' END AS pilot,
          COUNT(*) FILTER (WHERE zip_check)::int AS "zipChecks",
          COUNT(*) FILTER (WHERE zip_result)::int AS "zipResults",
          COUNT(*) FILTER (WHERE zip_empty)::int AS "zipEmpty",
          COUNT(*) FILTER (WHERE zip_error)::int AS "zipErrors",
          COUNT(*) FILTER (WHERE callback_start)::int AS "callbackStarts",
          CASE WHEN city_form AND standalone_form THEN 'both'
               WHEN city_form THEN 'city'
               WHEN standalone_form THEN 'standalone' END AS placement,
          COUNT(*)::int AS sessions, SUM(views)::int AS pageviews,
          COUNT(*) FILTER (WHERE invalid)::int AS "validationIssues",
          COUNT(*) FILTER (WHERE opened)::int AS "formViews",
          COUNT(*) FILTER (WHERE started)::int AS "formStarts",
          COUNT(*) FILTER (WHERE started AND NOT submitted)::int AS "noSubmit",
          COUNT(*) FILTER (WHERE NOT opened AND NOT started AND NOT submitted)::int AS "noView",
          COUNT(*) FILTER (WHERE opened AND NOT started AND NOT submitted)::int AS "viewOnly",
          COUNT(*) FILTER (WHERE submitted AND NOT (matched OR coverage OR duplicate OR failed))::int AS "noResult",
          COUNT(*) FILTER (WHERE submitted AND (matched OR coverage OR duplicate OR failed))::int AS "withResult",
          COUNT(*) FILTER (WHERE 'area' = ANY(edits))::int AS "areaEdits",
          COUNT(*) FILTER (WHERE 'timing' = ANY(edits))::int AS "timingEdits",
          COUNT(*) FILTER (WHERE 'phone' = ANY(edits))::int AS "phoneEdits",
          COUNT(*) FILTER (WHERE 'permission' = ANY(edits))::int AS "permissionEdits",
          COUNT(*) FILTER (WHERE 'optional' = ANY(edits))::int AS "optionalEdits",
          COUNT(*) FILTER (WHERE 'area' = ANY(issues))::int AS "areaErrors",
          COUNT(*) FILTER (WHERE 'timing' = ANY(issues))::int AS "timingErrors",
          COUNT(*) FILTER (WHERE 'phone' = ANY(issues))::int AS "phoneErrors",
          COUNT(*) FILTER (WHERE 'permission' = ANY(issues))::int AS "permissionErrors",
          COUNT(*) FILTER (WHERE 'optional' = ANY(issues))::int AS "optionalErrors",
          COUNT(*) FILTER (WHERE submitted)::int AS "formSubmits",
          COUNT(*) FILTER (WHERE matched)::int AS matched,
          COUNT(*) FILTER (WHERE coverage)::int AS coverage,
          COUNT(*) FILTER (WHERE duplicate)::int AS duplicates,
          COUNT(*) FILTER (WHERE failed)::int AS errors,
          COUNT(*) FILTER (WHERE tapped)::int AS calls,
          COUNT(*) FILTER (WHERE details)::int AS "formCompletes",
          COUNT(*) FILTER (WHERE tagged)::int AS tagged,
          COUNT(*) FILTER (WHERE callback)::int AS callbacks,
          COUNT(*) FILTER (WHERE blocked)::int AS "tagErrors"
        FROM visits GROUP BY week_start, paid, placement, pilot
      `,
      prisma.$queryRaw`
        WITH requests AS (
          SELECT TO_CHAR(date_trunc('week', "createdAt" AT TIME ZONE 'UTC' AT TIME ZONE 'America/New_York'), 'YYYY-MM-DD') AS week_start,
                 "adminStatus", "lastChannel",
                 EXISTS (SELECT 1 FROM "NotificationJob" j WHERE j."leadId" = l.id
                           AND j.payload->>'notificationType' = 'initial') AS queued
          FROM "Lead" l WHERE "createdAt" >= (${bounds.lo}::timestamptz AT TIME ZONE 'UTC')
                          AND "createdAt" < (${bounds.hi}::timestamptz AT TIME ZONE 'UTC')
        )
        SELECT week_start, COUNT(*)::int AS leads, COUNT(*) FILTER (WHERE queued)::int AS accepted,
               COUNT(*) FILTER (WHERE queued AND "lastChannel" = 'google_paid')::int AS "paidAccepted",
               COUNT(*) FILTER (WHERE queued AND "lastChannel" = 'google_organic')::int AS "organicAccepted",
               COUNT(*) FILTER (WHERE "adminStatus" = 'admitted')::int AS admits
        FROM requests GROUP BY week_start
      `
    ]);
    const weekMap = new Map();
    const getWeek = key => {
      if (!weekMap.has(key)) weekMap.set(key, {weekStart: key, google: {}, leads: 0, accepted: 0, paidAccepted: 0, admits: 0});
      return weekMap.get(key);
    };
    const addCounts = (target, counts) => {
      for (const [key, value] of Object.entries(counts)) target[key] = (target[key] || 0) + Number(value);
    };
    for (const {week_start, paid, placement, pilot, ...counts} of eventRows) {
      const w = getWeek(week_start);
      addCounts(w, counts);
      if (paid) addCounts(w.google, counts);
      if (pilot) {
        w.pilots ||= {};
        const group = w.pilots[pilot] ||= {google: {}};
        addCounts(group, counts);
        if (paid) addCounts(group.google, counts);
      }
      // Older views had no placement. Keep them in totals only.
      if (placement) {
        w.forms ||= {};
        const group = w.forms[placement] ||= {google: {}};
        addCounts(group, counts);
        if (paid) addCounts(group.google, counts);
      }
    }
    for (const {week_start, ...counts} of leadRows) Object.assign(getWeek(week_start), counts);
    const weeks = [...weekMap.values()].sort((a,b) => a.weekStart.localeCompare(b.weekStart))
      .map(w => ({...w, admitRatePct: w.leads ? Number((w.admits / w.leads * 100).toFixed(2)) : 0}));

    res.json({
      ok: true,
      from: from.toISOString().slice(0, 10),
      to: to.toISOString().slice(0, 10),
      weeks,
      adLandings: await landings
    });
  } catch (err) {
    console.error('Admin funnel stats failed', err);
    res.status(500).json({ error: 'Failed to load funnel stats' });
  }
});

app.get('/api/admin/no-provider-leads', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    const leads = await prisma.lead.findMany({
      where: { notifications: { none: { status: 'sent' } } },
      orderBy: { createdAt: 'desc' },
      take: 500,
      select: {
        id: true, zip: true, submittedBy: true, careDays: true,
        services: true, clientEmail: true, clientPhone: true,
        firstName: true, lastName: true, createdAt: true
      }
    });

    // Geocode unique ZIPs (Nominatim rate-limit: 1 req/s)
    const uniqueZips = [...new Set(leads.map((l) => l.zip).filter(Boolean))];
    const zipCoords = {};
    for (const zip of uniqueZips) {
      try {
        const geo = await geocodeAddress(`${zip}, USA`);
        if (geo) zipCoords[zip] = { lat: geo.lat, lon: geo.lon };
      } catch (_) { /* skip */ }
      await new Promise((r) => setTimeout(r, 1100));
    }

    const zipCountMap = {};
    leads.forEach((l) => { if (l.zip) zipCountMap[l.zip] = (zipCountMap[l.zip] || 0) + 1; });
    const heatPoints = Object.entries(zipCountMap)
      .filter(([zip]) => zipCoords[zip])
      .map(([zip, count]) => ({ zip, count, lat: zipCoords[zip].lat, lon: zipCoords[zip].lon }));

    res.json({ leads, heatPoints });
  } catch (err) {
    console.error('No-provider leads failed', err);
    res.status(500).json({ error: 'Failed to load data' });
  }
});

// GET /api/admin/providers/active-emails?minLeads=3 — emails of providers with >= minLeads leads sent
app.get('/api/admin/providers/active-emails', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  const requested = parseInt(req.query.minLeads || '3', 10);
  const minLeads = Number.isFinite(requested) && requested >= 0 ? requested : 3;
  try {
    // minLeads=0 means every provider, including those never sent a lead, which
    // an inner join would silently drop.
    const rows = minLeads === 0
      ? await prisma.$queryRawUnsafe(`
          SELECT p.id, p.name, p.email, p."secondaryContactEmail",
                 COUNT(DISTINCT ln."leadId")::int AS lead_count
          FROM "Provider" p
          LEFT JOIN "LeadNotification" ln
            ON ln."providerId" = p.id AND ln.status = 'sent'
          GROUP BY p.id, p.name, p.email, p."secondaryContactEmail"
          ORDER BY lead_count DESC, p.name ASC
        `)
      : await prisma.$queryRawUnsafe(`
          SELECT p.id, p.name, p.email, p."secondaryContactEmail",
                 COUNT(DISTINCT ln."leadId")::int AS lead_count
          FROM "Provider" p
          JOIN "LeadNotification" ln ON ln."providerId" = p.id AND ln.status = 'sent'
          GROUP BY p.id, p.name, p.email, p."secondaryContactEmail"
          HAVING COUNT(DISTINCT ln."leadId") >= $1
          ORDER BY lead_count DESC, p.name ASC
        `, minLeads);
    res.json({ providers: rows, minLeads });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/admin/client-emails — all unique client emails from leads + discharge referrals
app.get('/api/admin/client-emails', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const [leadEmails, dischargeEmails] = await Promise.all([
      prisma.lead.findMany({ select: { clientEmail: true }, where: { clientEmail: { not: null } } }),
      prisma.$queryRawUnsafe(`SELECT planner_email AS email FROM "DischargeReferral" WHERE planner_email IS NOT NULL AND planner_email <> ''`)
    ]);
    const all = new Set();
    leadEmails.forEach(r => { if (r.clientEmail && r.clientEmail !== 'Not provided') all.add(r.clientEmail.trim().toLowerCase()); });
    dischargeEmails.forEach(r => { if (r.email) all.add(r.email.trim().toLowerCase()); });
    res.json({ emails: [...all].sort() });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load emails' });
  }
});

require('./internal-notification-test').registerInternalNotificationTest(app, {
  authorized: req => hasAdminAccess(req, ['main']),
  prisma, geocode: geocodeZipCentroid, send: sendGenericEmail,
  audit: (id, details) => logAdminAction('admin', 'INTERNAL_NOTIFICATION_TEST', id, details, null)
});

// GET /api/admin/provider-notifications — all providers grouped by state with notification settings
app.get('/api/admin/provider-notifications', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    await ensureJobLeadTable();
    const rows = await prisma.$queryRawUnsafe(
      `SELECT id, name, city, state, email, "receiveClientLeads", "receiveJobLeads" FROM "Provider" ORDER BY state ASC, name ASC`
    );
    res.json({ providers: rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load providers' });
  }
});

// PATCH /api/admin/provider-notifications/:id — toggle client/job leads for a provider
app.patch('/api/admin/provider-notifications/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  const { id } = req.params;
  const { field, value } = req.body || {};
  if (!['receiveClientLeads', 'receiveJobLeads'].includes(field)) return res.status(400).json({ error: 'Invalid field' });
  if (typeof value !== 'boolean') return res.status(400).json({ error: 'value must be boolean' });
  try {
    await ensureJobLeadTable();
    await prisma.$executeRawUnsafe(
      `UPDATE "Provider" SET "${field}" = $1 WHERE id = $2`,
      value, id
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update provider' });
  }
});

app.get('/api/admin/territory/leads', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    await ensureWaitlistTable();
    const requests = await prisma.waitlistRequest.findMany({
      orderBy: { createdAt: 'desc' },
      take: req.query.view === 'list' ? 1000 : 500
    });

    res.set('Cache-Control', 'private, no-store');
    if (req.query.view === 'list') {
      const ageAt = require('./admin-attention').requestAgeAt(Date.now());
      return res.json({requests:requests.map(r=>({...r,...ageAt(r.createdAt)}))});
    }

    const uniqueZips = [...new Set(requests.map((r) => r.zip).filter(Boolean))];
    const zipCoords = {};
    for (const zip of uniqueZips) {
      try {
        const geo = await geocodeAddress(`${zip}, USA`);
        if (geo) zipCoords[zip] = { lat: geo.lat, lon: geo.lon };
      } catch (_) { /* skip */ }
      await new Promise((r) => setTimeout(r, 1100));
    }

    const zipCountMap = {};
    requests.forEach((r) => { if (r.zip) zipCountMap[r.zip] = (zipCountMap[r.zip] || 0) + 1; });
    const heatPoints = Object.entries(zipCountMap)
      .filter(([zip]) => zipCoords[zip])
      .map(([zip, count]) => ({ zip, count, lat: zipCoords[zip].lat, lon: zipCoords[zip].lon }));

    res.json({ requests, heatPoints });
  } catch (err) {
    console.error('Territory leads failed', err);
    res.status(500).json({ error: 'Failed to load data' });
  }
});

app.delete('/api/admin/territory/leads/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    await ensureWaitlistTable();
    await prisma.waitlistRequest.delete({ where: { id: req.params.id } });
    res.json({ ok: true });
  } catch (err) {
    console.error('Territory lead delete failed', err);
    res.status(500).json({ error: 'Could not delete.' });
  }
});

app.post('/api/job-notify', rateLimit, async (req, res) => {
  if (!EMAIL_ENABLED) return res.status(500).json({ error: 'Email not configured' });
  try {
    const { zip, name, email, phone, role, licensed, availability, timeline, experience, openToMultiple } = req.body || {};
    if (!zip || !email || !role) return res.status(400).json({ error: 'Missing zip, email, or role' });
    const zipMatch = String(zip || '').match(/\d{5}/);
    if (!zipMatch) return res.status(400).json({ error: 'Invalid ZIP code' });
    const safeZip = zipMatch[0];

    await ensureJobLeadTable();

    const geo = await geocodeAddress(`${safeZip}, USA`);
    if (!geo) return res.status(400).json({ error: 'Could not locate that ZIP code. Please check and try again.' });

    const allProviders = await prisma.$queryRawUnsafe(
      `SELECT id, email, "secondaryContactEmail", lat, lon, "serviceRadiusKm", "serviceZipCodes", "activelyHiring", "receiveJobLeads", "internalRole" FROM "Provider"`
    );

    const matchedProviders = allProviders.filter((p) => {
      // Unconditional and first, for the same reason as client leads: an internal
      // account must not receive real job leads even with activelyHiring and
      // receiveJobLeads both left switched on.
      if (isInternalProvider(p)) return false;
      if (p.activelyHiring === false) return false;
      if (p.receiveJobLeads === false) return false;
      const serviceZips = String(p.serviceZipCodes || '').split(',').map((z) => z.trim()).filter(Boolean);
      if (serviceZips.includes(safeZip)) return true;
      const radiusKm = Number(p.serviceRadiusKm) || 0;
      if (radiusKm <= 0) return false;
      return haversineKm(geo.lat, geo.lon, p.lat, p.lon) <= radiusKm;
    });

    const notifiedIds = matchedProviders.map((p) => p.id).join(',');
    await prisma.$executeRawUnsafe(
      `INSERT INTO "JobLead" ("id","zip","name","email","phone","role","licensed","availability","timeline","experience","openToMultiple","notifiedProviderIds","createdAt") VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())`,
      uuid(), safeZip,
      String(name || '').trim() || null,
      String(email || '').trim() || null,
      String(phone || '').trim() || null,
      String(role || '').trim() || null,
      String(licensed || '').trim() || null,
      String(availability || '').trim() || null,
      String(timeline || '').trim() || null,
      String(experience || '').trim() || null,
      String(openToMultiple || '').trim() || null,
      notifiedIds || null
    );

    for (const p of matchedProviders) {
      const recipientEmails = [String(p.email || '').trim(), String(p.secondaryContactEmail || '').trim()]
        .filter(Boolean)
        .filter((e, i, arr) => arr.indexOf(e) === i);
      if (!recipientEmails.length) continue;
      sendJobSeekerNotification({
        providerEmails: recipientEmails,
        candidateName: String(name || '').trim(),
        candidatePhone: String(phone || '').trim(),
        candidateEmail: String(email || '').trim(),
        zip: safeZip,
        role: String(role || '').trim(),
        licensed: String(licensed || '').trim(),
        availability: String(availability || '').trim(),
        timeline: String(timeline || '').trim(),
        experience: String(experience || '').trim(),
        openToMultiple: String(openToMultiple || '').trim()
      }).catch((err) => console.error('Job seeker notification failed for provider', p.id, err));
    }

    res.json({ ok: true, notifiedCount: matchedProviders.length });
  } catch (err) {
    console.error('Job notify failed', err);
    res.status(500).json({ error: 'Failed to process job seeker submission' });
  }
});

app.get('/api/admin/hiring/leads', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    await ensureJobLeadTable();
    const leads = await prisma.$queryRawUnsafe('SELECT * FROM "JobLead" ORDER BY "createdAt" DESC LIMIT 500');

    // Geocode unique ZIPs for heat map
    const uniqueZips = [...new Set((leads || []).map((l) => l.zip).filter(Boolean))];
    const zipCoords = {};
    for (const zip of uniqueZips) {
      try {
        const geo = await geocodeAddress(`${zip}, USA`);
        if (geo) zipCoords[zip] = { lat: geo.lat, lon: geo.lon };
      } catch (_) { /* skip */ }
      await new Promise((r) => setTimeout(r, 1100));
    }
    const zipCountMap = {};
    (leads || []).forEach((l) => { if (l.zip) zipCountMap[l.zip] = (zipCountMap[l.zip] || 0) + 1; });
    const heatPoints = Object.entries(zipCountMap)
      .filter(([zip]) => zipCoords[zip])
      .map(([zip, count]) => ({ zip, count, lat: zipCoords[zip].lat, lon: zipCoords[zip].lon }));

    // Build providers map for "View notified providers" feature
    const allProviderIds = new Set();
    (leads || []).forEach((l) => {
      String(l.notifiedProviderIds || '').split(',').map((s) => s.trim()).filter(Boolean).forEach((id) => allProviderIds.add(id));
    });
    let providersMap = {};
    if (allProviderIds.size) {
      const providerRows = await prisma.provider.findMany({
        where: { id: { in: [...allProviderIds] } },
        select: { id: true, name: true, email: true }
      });
      providerRows.forEach((p) => { providersMap[p.id] = { name: p.name, email: p.email }; });
    }

    res.json({ leads: leads || [], heatPoints, providers: providersMap });
  } catch (err) {
    console.error('Admin hiring leads failed', err);
    res.status(500).json({ error: 'Failed to load data' });
  }
});

app.delete('/api/admin/hiring/leads/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  const id = String(req.params.id || '').trim();
  if (!id) return res.status(400).json({ error: 'Missing id' });
  try {
    await ensureJobLeadTable();
    await prisma.$executeRawUnsafe('DELETE FROM "JobLead" WHERE "id" = $1', id);
    res.json({ ok: true });
  } catch (err) {
    console.error('Admin hiring lead delete failed', err);
    res.status(500).json({ error: 'Failed to delete lead' });
  }
});

app.get('/api/provider/job-seekers', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    await ensureJobLeadTable();
    const leads = await prisma.$queryRawUnsafe(
      `SELECT * FROM "JobLead" WHERE "notifiedProviderIds" LIKE $1 ORDER BY "createdAt" DESC LIMIT 100`,
      `%${ctx.providerId}%`
    );
    const hiringRows = await prisma.$queryRawUnsafe(
      `SELECT "activelyHiring" FROM "Provider" WHERE "id" = $1 LIMIT 1`,
      ctx.providerId
    );
    const activelyHiring = hiringRows[0]?.activelyHiring !== false;
    res.json({ leads: leads || [], activelyHiring });
  } catch (err) {
    console.error('Provider job seekers failed', err);
    res.status(500).json({ error: 'Failed to load job seeker data' });
  }
});

app.patch('/api/provider/actively-hiring', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    await ensureJobLeadTable();
    const enabled = req.body?.enabled !== false;
    await prisma.$executeRawUnsafe(`UPDATE "Provider" SET "activelyHiring" = $1 WHERE "id" = $2`, enabled, ctx.providerId);
    res.json({ ok: true, activelyHiring: enabled });
  } catch (err) {
    console.error('Actively hiring toggle failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider self-service coverage. A lead matches on a service ZIP OR inside the
// radius, so at least one of the two must stay active or the provider gets nothing.
const PROVIDER_MAX_RADIUS_MILES = 200;
const PROVIDER_MAX_SERVICE_ZIPS = 300;

app.patch('/api/provider/coverage', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });

    const mode = String(req.body?.mode || '').trim().toLowerCase();
    if (!['radius', 'zips', 'both'].includes(mode)) {
      return res.status(400).json({ error: 'mode must be radius, zips, or both' });
    }

    const wantsRadius = mode === 'radius' || mode === 'both';
    const wantsZips = mode === 'zips' || mode === 'both';

    let radiusKm = 0;
    if (wantsRadius) {
      const miles = Number(req.body?.radiusMiles);
      if (!Number.isFinite(miles) || miles <= 0) {
        return res.status(400).json({ error: 'Enter a radius greater than 0 miles.' });
      }
      if (miles > PROVIDER_MAX_RADIUS_MILES) {
        return res.status(400).json({ error: `Radius cannot exceed ${PROVIDER_MAX_RADIUS_MILES} miles.` });
      }
      radiusKm = miles * 1.60934;
    }

    let zipStorage = null;
    if (wantsZips) {
      const zips = normalizeZipCodeList(req.body?.zipCodes);
      if (!zips.length) {
        return res.status(400).json({ error: 'Enter at least one valid 5-digit ZIP code.' });
      }
      if (zips.length > PROVIDER_MAX_SERVICE_ZIPS) {
        return res.status(400).json({ error: `Enter at most ${PROVIDER_MAX_SERVICE_ZIPS} ZIP codes.` });
      }
      zipStorage = zips.join(',');
    }

    if (!radiusKm && !zipStorage) {
      return res.status(400).json({ error: 'Keep either a radius or ZIP codes active, or you will stop receiving leads.' });
    }

    const updated = await prisma.provider.update({
      where: { id: ctx.providerId },
      data: { serviceRadiusKm: radiusKm, serviceZipCodes: zipStorage },
      select: { serviceRadiusKm: true, serviceZipCodes: true }
    });

    await logAdminAction(
      'provider_user',
      'PROVIDER_COVERAGE_UPDATE',
      ctx.providerId,
      { mode, serviceRadiusKm: updated.serviceRadiusKm, serviceZipCodes: updated.serviceZipCodes },
      hashIp(req.ip || '')
    );

    res.json({
      ok: true,
      serviceRadiusKm: updated.serviceRadiusKm,
      serviceZipCodes: updated.serviceZipCodes
    });
  } catch (err) {
    console.error('Provider coverage update failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider self-service for contact details and listing address.
//
// Deliberately excludes four fields, each for a specific reason:
//   name       changes providerSlug(), which changes the indexed
//              /provider/<slug>-<id> URL. Admin-only so a rename is a
//              considered decision rather than a side effect.
//   email      the primary lead-notification address and the account link.
//              A typo here silently stops referrals arriving.
//   careType   decides which service pages list the provider. Letting an
//              agency self-classify reintroduces the home-care-on-hospice-pages
//              problem we just fixed.
//   plan/billing  payment state, set by Stripe webhooks only.
app.patch('/api/provider/profile', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const current = ctx.provider;
    const data = {};

    if (req.body?.phone !== undefined) {
      const phone = String(req.body.phone).trim();
      if (phone && phone.replace(/\D/g, '').length < 10) {
        return res.status(400).json({ error: 'Enter a phone number with at least 10 digits.' });
      }
      data.phone = phone || null;
    }

    if (req.body?.website !== undefined) {
      let site = String(req.body.website).trim();
      if (site) {
        if (!/^https?:\/\//i.test(site)) site = `https://${site}`;
        try {
          const u = new URL(site);
          if (!u.hostname.includes('.')) throw new Error('no tld');
        } catch (_err) {
          return res.status(400).json({ error: 'Enter a valid website address, for example example.com' });
        }
      }
      data.website = site || null;
    }

    if (req.body?.secondaryContactEmail !== undefined) {
      const secondary = String(req.body.secondaryContactEmail).trim().toLowerCase();
      if (secondary && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(secondary)) {
        return res.status(400).json({ error: 'Enter a valid second contact email, or leave it blank.' });
      }
      data.secondaryContactEmail = secondary || null;
    }

    // Address is all-or-nothing: a street without a matching city, state and
    // ZIP cannot be geocoded, and a stale lat/lon means the provider quietly
    // stops matching nearby families.
    const wantsAddress = ['street', 'city', 'state', 'zip'].some((k) => req.body?.[k] !== undefined);
    if (wantsAddress) {
      const street = String(req.body?.street ?? '').trim();
      const city = String(req.body?.city ?? '').trim();
      const state = String(req.body?.state ?? '').trim().toUpperCase();
      const zip = String(req.body?.zip ?? '').trim();
      if (!street || !city || !state || !zip) {
        return res.status(400).json({ error: 'Street, city, state and ZIP are all required to change your address.' });
      }
      if (!/^[A-Z]{2}$/.test(state)) {
        return res.status(400).json({ error: 'Use the two-letter state code, for example AZ.' });
      }
      if (!/^\d{5}$/.test(zip)) {
        return res.status(400).json({ error: 'Enter a five-digit ZIP code.' });
      }
      const full = `${street}, ${city}, ${state} ${zip}`;
      if (full !== String(current.address || '').trim()) {
        const geo = await geocodeAddress(full);
        // Refusing is the safe failure. Saving an address whose coordinates
        // still point at the old location would silently break lead matching,
        // and the provider would have no way to tell.
        if (!geo || !Number.isFinite(geo.lat) || !Number.isFinite(geo.lon)) {
          return res.status(422).json({
            error: 'We could not locate that address, so nothing was saved. Check the street and ZIP, or contact us and we will set it manually.'
          });
        }
        data.address = full;
        data.city = city;
        data.state = state;
        data.zip = zip;
        data.lat = geo.lat;
        data.lon = geo.lon;
      }
    }

    if (!Object.keys(data).length) {
      return res.status(400).json({ error: 'Nothing to update.' });
    }

    const updated = await prisma.provider.update({
      where: { id: ctx.providerId },
      data,
      select: {
        phone: true, website: true, secondaryContactEmail: true,
        address: true, city: true, state: true, zip: true, lat: true, lon: true
      }
    });

    await logAdminAction(
      'provider_user',
      'PROVIDER_PROFILE_UPDATE',
      ctx.providerId,
      { fields: Object.keys(data), regeocoded: data.lat !== undefined },
      hashIp(req.ip || '')
    );

    res.json({ ok: true, provider: updated });
  } catch (err) {
    console.error('Provider profile update failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider CMS context. The first runtime consumer of ProviderExternalIdentity.
//
// Resolves the authenticated provider ONLY. There is deliberately no providerId
// parameter anywhere in the path, query or body: the id comes from the bearer
// token via getProviderContext(), so one provider cannot inspect another's CMS
// context by guessing an id.
//
// Read-only. It creates no identity, writes nothing, and performs no fuzzy
// matching. Unresolvable providers get a structured status, not an error - "we
// have not matched you to CMS yet" is an ordinary state, not a failure.
//
// This is backend foundation. No Market Intelligence capability is flipped to
// available by it, and no UI consumes it yet.
app.get('/api/provider-intelligence/cms-context', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const result = await resolveProviderCmsContext(prisma, ctx.providerId);
    res.json(result);
  } catch (err) {
    console.error('Provider CMS context failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider CMS market overlap. Same isolation contract as cms-context: resolves
// the authenticated provider ONLY, with no providerId anywhere in the path, query
// or body, so one provider cannot inspect another's market.
//
// Read-only, and CMS supply data only - it returns no Best Hospice account
// information about any provider, including the caller's own billing or contact
// details.
//
// Backend foundation. No Market Intelligence capability is flipped by it and no
// UI consumes it yet.
app.get('/api/provider-intelligence/my-market', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const result = await buildProviderCmsMarket(prisma, ctx.providerId);
    res.json(result);
  } catch (err) {
    console.error('Provider CMS market failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Completed-month activity plus the latest available CMS snapshot for this location.
require('./provider-quality-work').registerWork(app, {
  db: prisma, auth: requireProviderAuth, context: getProviderContext,
  quality: CMS_QUALITY_INTELLIGENCE_ENABLED ? buildProviderCmsQuality : null,
  competitors: CMS_COMPETITOR_INTELLIGENCE_ENABLED ? buildProviderCmsCompetitors : null,
  mailReady: emailEnabled, send: sendGenericEmail
});

app.get('/api/provider/executive-report', requireProviderAuth, async (req, res) => {
  res.set('Cache-Control', 'private, no-store');
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Please sign in again.' });
    const report = await buildExecutiveReport(prisma, ctx.provider, {
      quality: CMS_QUALITY_INTELLIGENCE_ENABLED ? buildProviderCmsQuality : null,
      funnel: PROVIDER_FUNNEL_V1_ENABLED,
      month: req.query.month
    });
    if (!report) return res.status(400).json({ error: 'Select a completed month in the past year.' });
    res.json(report);
  } catch {
    res.status(500).json({ error: 'Report unavailable. Please try again.' });
  }
});

// Provider CMS quality intelligence. Same isolation contract as my-market and
// cms-context: the provider is resolved from the bearer token ONLY, and there is
// no providerId in the path, query or body, so one provider cannot read another's
// quality report.
//
// Read-only, and CMS-published measures only. It returns no Best Hospice account
// information about any provider - not the caller's own billing or contact
// details, and nothing at all about the overlapping hospices beyond the CMS
// facility identity My Market already exposes.
//
// Every unresolved case comes back as a structured status rather than an error or
// a zero: an unmatched, ambiguous or unmeasured hospice must render a reason, not
// a fabricated report.
app.get('/api/provider-intelligence/quality', requireProviderAuth, async (req, res) => {
  try {
    // Defence in depth behind the release gate. requireProviderAuth has already
    // run, so this weakens no authentication - it only refuses to serve a module
    // that has not been activated yet, even to a caller holding a valid token.
    //
    // 404 rather than a structured quality response: while the gate is off the
    // feature genuinely is not live, and returning a fail-closed status such as
    // no_quality_data would imply it is and would be the misleading message this
    // gate exists to prevent.
    if (!CMS_QUALITY_INTELLIGENCE_ENABLED) return res.status(404).json({ error: 'Not found' });
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const result = await buildProviderCmsQuality(prisma, ctx.providerId);
    res.json(result);
  } catch (err) {
    console.error('Provider CMS quality failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider CMS competitor landscape. Same isolation contract as my-market,
// quality and cms-context: the provider is resolved from the bearer token ONLY,
// and there is no providerId in the path, query or body, so one provider cannot
// read another's competitor list.
//
// Thin by design. Every rule that matters - what counts as a competitor, the
// ordering, what "CMS published X of Y" means, and which hospices may carry a
// Best Hospice partner badge - lives in cms-hospice-competitors.js and is
// covered by scripts/test-cms-hospice-competitors.js. This handler adds no
// logic of its own and reshapes nothing, so the API and the service cannot
// drift apart.
//
// Read-only, and CMS supply data only. It returns no Best Hospice account
// information about anyone: not the caller's billing or contact details, and
// nothing about an overlapping hospice beyond the CMS facility identity and a
// single partner boolean. The service excludes internal accounts from that
// boolean in SQL, so an internal reference record can never surface here as a
// partner organisation.
//
// Every unresolved case comes back as a structured status rather than an error
// or a zero. A provider with no overlapping hospice is a RESOLVED market with an
// empty list, not a failure - the UI shows a neutral zero-overlap state.
app.get('/api/provider-intelligence/competitors', requireProviderAuth, async (req, res) => {
  try {
    // Defence in depth behind the release gate, exactly as the quality endpoint
    // does. requireProviderAuth has already run, so this weakens no
    // authentication - it only refuses to serve a module that has not been
    // activated yet, even to a caller holding a valid token.
    //
    // 404 rather than a structured competitor response: while the gate is off the
    // feature genuinely is not live, and returning a fail-closed status such as
    // no_service_area would imply it is and would be the misleading message this
    // gate exists to prevent. No competitor row, count or partner flag is
    // computed, because the service is never called.
    if (!CMS_COMPETITOR_INTELLIGENCE_ENABLED) return res.status(404).json({ error: 'Not found' });
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const result = await buildProviderCmsCompetitors(prisma, ctx.providerId);
    res.json(result);
  } catch (err) {
    console.error('Provider CMS competitors failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Head-to-head CMS quality comparison against ONE overlapping hospice.
//
// This is the first provider-intelligence endpoint that takes a request
// parameter, so the isolation contract is worth stating precisely. The
// AUTHENTICATED PROVIDER still comes only from the bearer token - there is no
// providerId in the path, query or body, and :ccn identifies the OTHER hospice,
// never the caller.
//
// :ccn is validated against /^[0-9A-Z]{6}$/ and then checked against the
// authenticated provider's own CMS overlap set before any quality data is
// returned. Both checks live in the service, which fails closed with
// invalid_ccn and competitor_not_in_market. Without the second check this would
// be an arbitrary lookup over every ingested CMS facility; the overlap set is
// the authorization boundary, and a hospice that shares no CMS-reported service
// ZIP code with the caller is simply not readable through it.
//
// Thin by design, exactly like the landscape route. Everything that matters -
// the authorization rule, the single pinned quality release, the direction-aware
// comparison, the suppression semantics and the partner badge - lives in
// cms-hospice-competitor-detail.js and is covered by
// scripts/test-cms-hospice-competitor-detail.js.
app.get('/api/provider-intelligence/competitors/:ccn', requireProviderAuth, async (req, res) => {
  try {
    // The SAME release gate as the landscape endpoint. One gate protects both,
    // checked before provider context is resolved and before any service runs.
    if (!CMS_COMPETITOR_INTELLIGENCE_ENABLED) return res.status(404).json({ error: 'Not found' });
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const result = await buildProviderCmsCompetitorDetail(prisma, ctx.providerId, req.params.ccn);
    res.json(result);
  } catch (err) {
    console.error('Provider CMS competitor detail failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider CMS roster and facility changes — "What's Changed".
//
// Same isolation contract as my-market, quality, competitors and cms-context:
// the provider is resolved from the bearer token ONLY. There is no providerId in
// the path, query or body, so one provider cannot read another's market changes,
// and there is no admin override, no CCN lookup, no public variant and no
// unauthenticated fallback.
//
// Thin by design, like its siblings. Every rule that matters - which two
// releases are compared, what counts as a change, the normalisation that
// suppresses cosmetic differences, why an ownership value becoming unpublished is
// NOT an ownership change, and the union of the two release-scoped markets that
// keeps a departed hospice visible - lives in cms-hospice-roster-changes.js and
// is covered by scripts/test-cms-roster-changes.js. This handler adds no logic
// and reshapes nothing, so the API and the service cannot drift apart. In
// particular it does NOT re-scope the comparison to the current market: doing so
// would silently reintroduce the defect that made roster departures invisible.
//
// EVERY UNRESOLVED CASE IS A STRUCTURED STATUS, NOT AN ERROR. The result is
// passed through verbatim, exactly as quality and competitors do. That matters
// most for insufficient_history: production holds one ingested observation
// release, so today that is the honest and expected answer, and it is a 200 with
// empty event arrays - never a 4xx, never a 5xx, and never zeroes dressed up as
// findings. Turning it into an error would misreport a working feature as broken.
//
// Read-only, and public CMS supply data only. It returns no Best Hospice account
// information about anyone - not the caller's billing, subscription or contact
// details, and nothing about any other hospice beyond CMS facility identity. No
// partner flag, no lead, referral, conversion or funnel data, and no ranking,
// score, grade or percentile.
app.get('/api/provider-intelligence/roster-changes', requireProviderAuth, async (req, res) => {
  try {
    // Defence in depth behind the release gate, exactly as the quality,
    // competitor and funnel endpoints do. requireProviderAuth has already run, so
    // this weakens no authentication - it refuses to serve a module that has not
    // been activated yet, even to a caller holding a valid token.
    //
    // 404 rather than a structured response, matching the established convention:
    // while the gate is off the feature genuinely is not live, the service is
    // never called, and returning a status such as insufficient_history would
    // imply the module exists and is merely short of data. It also makes the
    // response indistinguishable from an unknown path, so the existence of an
    // internal flag is not disclosed.
    if (!CMS_ROSTER_CHANGES_ENABLED) return res.status(404).json({ error: 'Not found' });
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const result = await buildProviderRosterChanges(prisma, ctx.providerId);
    res.json(result);
  } catch (err) {
    // The message is logged, never returned. No stack trace, no SQL and no
    // provider identifier reaches the client.
    console.error('Provider CMS roster changes failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── PROVIDER MARKET INTELLIGENCE ────────────────────────────────────────────
// Capability model for the intelligence shell. Every module reports one of
// three states, and the difference between them matters:
//
//   available       we hold the data now and the module can render real numbers
//   coming_soon     the data exists publicly for this provider type but we have
//                   not ingested it per-provider yet
//   not_applicable  no such dataset exists for this provider type, so the
//                   module should say so rather than promise it later
//
// This is what stops the shell from implying that fabricated data belongs to a
// real provider, and what a future ingestion phase flips rather than replaces.
const INTELLIGENCE_MODULES = [
  'bestHospiceLeadAnalytics',
  'providerFunnelV1',
  'cmsMarketOverlap',
  'cmsQuality',
  'cmsCompetitors',
  'cmsRosterChanges',
  'cmsRatings',
  'cahps',
  'competitorBenchmarking',
  'geographicDemand',
  'marketOpportunity',
  'stateLicensing',
  'reports'
];

// CMS publishes hospice quality, star and CAHPS datasets. There is no
// equivalent we ingest for non-medical home care or palliative care, and none
// at all for assisted living or any provider type we have not modelled yet.
const CMS_QUALITY_PROVIDER_TYPES = new Set(['hospice']);

// Capability derivation must NOT go through normalizeCareType(), which falls
// back to 'hospice' for anything unrecognised. That default is right for
// service-page routing but wrong here: it would tell an assisted-living
// provider that Medicare publishes hospice quality data about them. An
// unmodelled provider type inherits no datasets.
const KNOWN_INTELLIGENCE_TYPES = {
  hospice: 'hospice',
  'hospice-care': 'hospice',
  palliative: 'palliative',
  'palliative-care': 'palliative',
  home: 'home',
  'home-care': 'home'
};
const TYPE_LABELS = { hospice: 'hospice', palliative: 'palliative care', home: 'home care' };

function providerIntelligenceCapabilities(provider) {
  const raw = String(provider?.careType || '').trim().toLowerCase();
  const careType = KNOWN_INTELLIGENCE_TYPES[raw] || null;
  const cmsCovered = careType ? CMS_QUALITY_PROVIDER_TYPES.has(careType) : false;
  // Reads correctly for a known type ("for home care providers") and for an
  // unmodelled one ("for your provider type").
  const typePhrase = careType ? `${TYPE_LABELS[careType]} providers` : 'your provider type';

  const cmsState = cmsCovered
    ? { status: 'coming_soon', reason: 'Medicare publishes this for hospices. We are preparing per-provider matching.' }
    : { status: 'not_applicable', reason: `Medicare does not publish this dataset for ${typePhrase}.` };

  const caps = {
    bestHospiceLeadAnalytics: {
      status: 'available',
      reason: 'Drawn from your own referral activity on Best Hospice.'
    },
    // Provider Funnel V1, behind its release gate.
    //
    // Deliberately NOT derived from the provider's type of care: this is Best
    // Hospice's own referral record, not a CMS dataset. A home care, palliative
    // or not-yet-modelled provider receives referrals through Best Hospice
    // exactly as a hospice does, so gating it on CMS coverage would hide a
    // provider's own data from them for a reason that has nothing to do with it.
    //
    // The identifier itself is left out of this comment on purpose: the waitlist
    // durability suite deny-lists consumer-routing identifiers on every changed
    // line of server.js, and that guard is worth more blunt than precise.
    //
    // GATE OFF yields coming_soon, and the page reads this key to decide whether
    // to reveal the module at all. With the gate off it renders no compact card,
    // no expand control and no request - the Market Intelligence page looks
    // exactly as it did before this feature existed. The reason string is
    // written for that state, because with the gate off it is the only one a
    // provider could ever see.
    providerFunnelV1: PROVIDER_FUNNEL_V1_ENABLED
      ? { status: 'available', reason: 'Drawn from the referrals Best Hospice sent you and the statuses you recorded.' }
      : { status: 'coming_soon', reason: 'Your Best Hospice referral activity, drawn from your own records.' },
    // The first CMS dataset we can actually resolve per provider.
    //
    // "available" here is a PRECONDITION, not a promise that data exists: it says
    // only that this care type maps to a CMS source we ingest. The My Market
    // endpoint remains the authority. A hospice with no verified identity, an
    // ambiguous identity, a missing facility or no service area still receives a
    // fail-closed state from it and the UI renders no metrics.
    cmsMarketOverlap: cmsCovered
      ? { status: 'available', reason: 'Built from your CMS-reported hospice service area.' }
      : { status: 'not_applicable', reason: `Medicare does not publish a hospice service area for ${typePhrase}.` },
    // The second CMS dataset we can resolve per provider, behind the release gate.
    //
    // GATE OFF is the default and yields cmsState verbatim - byte-identical to
    // what this module reported before Quality Intelligence V1 existed, for
    // every care type. Nothing else in the capability model changes, so the
    // Quality panel shows the same Coming soon card it always did.
    //
    // GATE ON has the same PRECONDITION meaning as cmsMarketOverlap: it says
    // this care type maps to a CMS source whose quality measures we ingest, NOT
    // that CMS published measures for this particular hospice. The quality
    // endpoint remains the authority and still returns a fail-closed status for
    // an unmatched, ambiguous or unmeasured provider, in which case the UI
    // renders a reason and no numbers.
    cmsQuality: CMS_QUALITY_INTELLIGENCE_ENABLED
      ? (cmsCovered
        ? { status: 'available', reason: 'Built from CMS-published hospice quality measures for your CCN.' }
        : { status: 'not_applicable', reason: `Medicare does not publish hospice quality measures for ${typePhrase}.` })
      : cmsState,
    // The third CMS dataset we can resolve per provider: the hospices that
    // overlap this provider's CMS-reported service area.
    //
    // A NEW key rather than a flip of competitorBenchmarking, deliberately.
    // competitorBenchmarking backs the Relative Performance and Position Over
    // Time cards, which are head-to-head comparison and historical trend - one
    // is a later phase and the other is not planned. Flipping it would mark all
    // three Available now and promise two features that do not exist. This is
    // exactly how Quality was activated: cmsQuality went available while
    // cmsRatings and cahps stayed on cmsState.
    //
    // Same PRECONDITION meaning as cmsMarketOverlap: it says this care type maps
    // to a CMS source whose service areas we ingest, NOT that this particular
    // hospice resolved to a CMS facility. The competitors endpoint remains the
    // authority - an unmatched, ambiguous, unfound or service-arealess hospice
    // still receives a fail-closed status from it, and the UI then renders a
    // plain-language reason with no metrics and nothing to expand.
    //
    // GATE OFF is the default and yields cmsState verbatim - the same Coming soon
    // card this module showed before Competitor Intelligence existed, for every
    // care type. The page reads this key to decide whether to offer the module at
    // all, so with the gate off it renders no expand control and issues no
    // request.
    cmsCompetitors: CMS_COMPETITOR_INTELLIGENCE_ENABLED
      ? (cmsCovered
        ? { status: 'available', reason: 'Built from the hospices that share your CMS-reported service area.' }
        : { status: 'not_applicable', reason: `Medicare does not publish a hospice service area for ${typePhrase}, so there is no CMS overlap to compare.` })
      : cmsState,
    // The release-over-release view of the same CMS data the three modules above
    // read as a snapshot: which hospices entered or left this provider's market,
    // and which changed their published name, address or ownership classification.
    //
    // A NEW key rather than a flip of competitorBenchmarking, for the same reason
    // cmsCompetitors was a new key: competitorBenchmarking backs Relative
    // Performance and Position Over Time, which are head-to-head comparison and
    // historical TREND. Neither is this, and flipping it would promise two
    // features that do not exist.
    //
    // "available" is a PRECONDITION, not a promise that findings exist. It says
    // only that this care type maps to a CMS source we ingest. The endpoint
    // remains the authority: with one ingested release it answers
    // insufficient_history, which is a correct product state, not an error. The
    // capability layer deliberately does not consult release counts - whether the
    // FEATURE exists and whether THIS PROVIDER has a comparison to show are
    // separate questions, answered in separate places.
    cmsRosterChanges: CMS_ROSTER_CHANGES_ENABLED
      ? (cmsCovered
        ? { status: 'available', reason: 'Changes CMS published about the hospices in your service area since its previous data release.' }
        : { status: 'not_applicable', reason: `Medicare does not publish a hospice service area for ${typePhrase}, so there is no CMS market to compare across releases.` })
      : cmsState,
    // Deliberately unchanged. The star-rating and CAHPS CARDS still describe
    // work we have not built as its own module; the family-caregiver survey
    // appears inside Quality Intelligence only, and only when CMS published it.
    cmsRatings: cmsState,
    cahps: cmsState,
    competitorBenchmarking: {
      status: 'coming_soon',
      reason: 'Requires matching your organization to public provider records in your area.'
    },
    geographicDemand: {
      status: 'coming_soon',
      reason: 'Built from where families search and request care.'
    },
    marketOpportunity: {
      status: 'coming_soon',
      reason: 'Combines local demand with participating-provider coverage.'
    },
    stateLicensing: {
      status: 'not_applicable',
      reason: 'State licensing records are not yet integrated for any provider type.'
    },
    reports: {
      status: 'coming_soon',
      reason: 'Will summarize the modules above once they carry data.'
    }
  };

  // Every module must be accounted for, so a new one cannot be silently
  // missing from the response and render as undefined in the UI.
  for (const key of INTELLIGENCE_MODULES) {
    if (!caps[key]) caps[key] = { status: 'coming_soon', reason: '' };
  }
  return caps;
}

// Scoped to the active location, matching every other dashboard section. CMS
// quality measures are published per certified location rather than per
// company, so a roll-up across locations would not be meaningful without a
// separate design.
// ─── PROVIDER REFERRAL FUNNEL ────────────────────────────────────────────────
// What happened, inside Best Hospice, to the referrals we sent THIS provider.
//
// PROVIDER-PRIVATE. The provider identity comes from ctx.providerId, which is
// resolved from the bearer token, and from nowhere else. There is no providerId
// in the path, the query or the body, and no branch of this handler reads one:
// a caller cannot name another provider even by guessing a real id. Unlike the
// competitor detail route there is no second party here at all, so the only
// parameter accepted is the window.
//
// The window is validated against the service's own closed set BEFORE any query
// runs, so an unrecognised value costs no database work and returns 400 rather
// than a zeroed funnel that would look like a real empty period. An absent
// window takes the documented default; an EMPTY or repeated one does not, and
// is rejected. `?window=30d&window=90d` arrives as an array, and
// `?window[]=30d` as an array of one whose toString is exactly '30d', so the
// typeof check is what stops the second from resolving by accident.
//
// options.now is NOT reachable over HTTP. The options object is built here from
// the validated window alone, so no request can move the cohort boundary.
//
// Counts only. No consumer name, email, phone, address, free text, session id
// or lead id is in the response, no other provider's data is, and no CMS,
// competitor, routing or eligibility data is - provider-funnel.js is a leaf with
// zero requires, so it cannot reach any of them.
app.get('/api/provider/funnel', requireProviderAuth, async (req, res) => {
  try {
    // Defence in depth behind the release gate, exactly as the quality and
    // competitor endpoints do. requireProviderAuth has already run, so this
    // weakens no authentication - it refuses to serve a module that has not been
    // activated yet, even to a caller holding a valid token. 404 rather than a
    // structured response: while the gate is off the feature genuinely is not
    // live, and the service is never called, so no count is computed.
    if (!PROVIDER_FUNNEL_V1_ENABLED) return res.status(404).json({ error: 'Not found' });
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });

    const requested = req.query.window;
    const windowKey = requested === undefined ? PROVIDER_FUNNEL_DEFAULT_WINDOW : requested;
    if (typeof windowKey !== 'string'
        || !Object.prototype.hasOwnProperty.call(FUNNEL_WINDOWS, windowKey)) {
      return res.status(400).json({
        error: 'Invalid window',
        allowed: Object.keys(FUNNEL_WINDOWS)
      });
    }

    const result = await buildProviderFunnel(prisma, ctx.providerId, { window: windowKey });
    if (result.status !== FUNNEL_STATUS.OK) {
      // Unreachable: the window was validated above and ctx.providerId is an
      // already-resolved provider. If it ever fires, an upstream contract
      // changed, and the honest answer is an error - never a fail-closed status
      // dressed up as a real funnel with four zeroed buckets.
      console.error('Provider funnel returned an unexpected status', result.status);
      return res.status(500).json({ error: 'Server error' });
    }
    res.json({ ok: true, ...result });
  } catch (err) {
    console.error('Provider funnel failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/provider/intelligence/capabilities', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const p = ctx.provider;
    res.json({
      ok: true,
      provider: {
        id: p.id,
        name: p.name,
        // Raw, not normalized: an unmodelled type must not be reported as
        // hospice just because that is the routing default.
        careType: String(p.careType || '').trim().toLowerCase() || null,
        city: p.city || '',
        state: p.state || ''
      },
      // Neutral on purpose: serviceRadiusKm is a lead-delivery setting, not a
      // market boundary. The eventual definition of "market" may be a county,
      // a metro, a ZIP set or a custom territory.
      market: {
        label: p.city && p.state ? `${p.city}, ${p.state}` : (p.state || 'your area'),
        basis: 'provider_location',
        serviceRadiusMiles: p.serviceRadiusKm ? Math.round(p.serviceRadiusKm / 1.60934) : null
      },
      capabilities: providerIntelligenceCapabilities(p)
    });
  } catch (err) {
    console.error('Provider intelligence capabilities failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/admin/main/website-events', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const confirmation = String(req.body?.confirmation || '').trim();
  if (confirmation !== 'CLEAR_WEBSITE_EVENTS') {
    return res.status(400).json({ error: 'Confirmation phrase required.' });
  }
  try {
    await ensureWebsiteEventsTable();
    const deletedCount = await prisma.$executeRawUnsafe('DELETE FROM website_events');
    res.json({ ok: true, deletedCount: Number(deletedCount || 0) });
  } catch (err) {
    console.error('Admin website-events clear failed', err);
    res.status(500).json({ error: 'Failed to clear website analytics data' });
  }
});

app.delete('/api/admin/main/leads/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const leadId = String(req.params.id || '').trim();
  if (!leadId) {
    return res.status(400).json({ error: 'Missing lead id' });
  }
  try {
    // Capture enough to identify the lead afterwards; once the row is gone the
    // audit entry is the only record that it ever existed.
    const lead = await prisma.lead.findUnique({
      where: { id: leadId },
      select: { id: true, zip: true, clientEmail: true, firstName: true, lastName: true, createdAt: true }
    });
    if (!lead) return res.status(404).json({ error: 'Lead not found' });
    const notifiedCount = await prisma.leadNotification.count({ where: { leadId } });

    await prisma.$transaction([
      prisma.notificationJob.deleteMany({ where: { leadId } }),
      prisma.leadOutcomeEvent.deleteMany({ where: { leadOutcome: { leadId } } }),
      prisma.leadOutcome.deleteMany({ where: { leadId } }),
      prisma.providerImpression.deleteMany({ where: { leadId } }),
      prisma.leadNotification.deleteMany({ where: { leadId } }),
      prisma.lead.delete({ where: { id: leadId } })
    ]);

    await prisma.provider.updateMany({ data: { leadCount: 0 } });
    const grouped = await prisma.leadNotification.groupBy({
      by: ['providerId'],
      where: { status: 'sent' },
      _count: { _all: true }
    });
    for (const row of grouped) {
      await prisma.provider.update({
        where: { id: row.providerId },
        data: { leadCount: row._count._all || 0 }
      });
    }

    await logAdminAction(
      'admin',
      'LEAD_DELETED',
      leadId,
      {
        zip: lead.zip || null,
        clientEmail: lead.clientEmail || null,
        name: [lead.firstName, lead.lastName].filter(Boolean).join(' ') || null,
        createdAt: lead.createdAt,
        notificationsRemoved: notifiedCount
      },
      hashIp(req.ip || '')
    );

    res.json({ ok: true, deletedLeadId: leadId });
  } catch (err) {
    console.error('Admin lead delete failed', err);
    res.status(500).json({ error: 'Failed to delete lead' });
  }
});

require('./admin-demand').registerDemand(app, prisma, hasAdminAccess);

// Read-only attention queue. No geocoding, sends, retries or outcome mutations.
app.get('/api/admin/main/attention', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  res.set('Cache-Control', 'no-store');
  try {
    await ensureWaitlistTable();
    await ensureLeadAdminStatusColumns();
    const limit = 1000;
    const [requests, leads] = await Promise.all([
      prisma.waitlistRequest.findMany({ orderBy: { createdAt: 'desc' }, take: limit }),
      prisma.lead.findMany({ orderBy: { createdAt: 'desc' }, take: limit,
        include: { notifications: { include: { provider: { select: { name: true } } } }, outcomes: true } })
    ]);
    const jobs = await prisma.notificationJob.findMany({ where: { leadId: { in: leads.map(l => l.id) } },
      select: { leadId: true, providerId: true, status: true, updatedAt: true } });
    const { buildAttentionQueue } = require('./admin-attention');
    const items = buildAttentionQueue({ requests, leads, jobs });
    const meta = { checkedAt: new Date().toISOString(), limited: requests.length === limit || leads.length === limit };
    if (req.query.summary === '1') {
      const counts = {notification:0, routing:0, unmatched:0, followup:0};
      for (const item of items) {
        if (item.contactState === 'known_test' || item.ageBand === 'historical') continue;
        counts[item.kind]++;
      }
      return res.json({counts, ...meta});
    }
    res.json({items, ...meta});
  } catch (err) {
    console.error('Admin attention queue failed', err.message);
    res.status(500).json({ error: 'Unable to load the attention queue. Try refreshing.' });
  }
});

// GET /api/admin/main/leads-all — all leads with name, zip, date, admin status, and notified providers
app.get('/api/admin/main/leads-all', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    await ensureLeadAdminStatusColumns();
    const [leads, providers] = await Promise.all([
      prisma.$queryRawUnsafe(`
        SELECT l.id, l."firstName", l."lastName", l.zip, l."clientEmail", l."clientPhone", l."createdAt",
               l."adminStatus", l."adminProviderId"
        FROM "Lead" l
        ORDER BY l."createdAt" DESC
      `),
      prisma.provider.findMany({ select: { id: true, name: true, state: true }, orderBy: [{ state: 'asc' }, { name: 'asc' }] })
    ]);
    res.json({ leads, providers });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PATCH /api/admin/main/leads/:id/admin-status — set adminStatus and optional adminProviderId
app.patch('/api/admin/main/leads/:id/admin-status', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  const leadId = String(req.params.id || '').trim();
  const { status, providerId } = req.body || {};
  const allowed = ['admitted', 'no_update', 'bad_lead', null];
  if (!allowed.includes(status)) return res.status(400).json({ error: 'Invalid status' });
  try {
    await ensureLeadAdminStatusColumns();
    await prisma.$executeRawUnsafe(
      `UPDATE "Lead" SET "adminStatus" = $1, "adminProviderId" = $2 WHERE id = $3`,
      status, status === 'admitted' ? (providerId || null) : null, leadId
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Blog: email verification start
app.post('/api/blog/verify/start', async (req, res) => {
  try {
    const { email, city, state, captchaToken } = req.body || {};
    const normEmail = normalizeEmail(email);
    const normCity = normalizeCityState(city);
    const normState = normalizeCityState(state);
    if (!normEmail || !normCity || !normState) {
      return res.status(400).json({ error: 'Email, city, and state are required' });
    }
    const captchaResult = await verifyTurnstile(captchaToken, req.ip);
    if (!captchaResult.success) {
      return res.status(403).json({ error: 'Captcha verification failed.', details: captchaResult['error-codes'] || captchaResult.error });
    }
    const code = generateCode();
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
    await prisma.blogEmailVerification.create({
      data: { id: uuid(), email: normEmail, city: normCity, state: normState, code, expiresAt }
    });
    const html = `
      <div style="font-family: Arial, sans-serif; line-height:1.5; color:#111">
        <p>Your Best Hospice and Home Health verification code:</p>
        <p style="font-size:22px; font-weight:800; letter-spacing:2px;">${code}</p>
        <p>Enter this code to create a blog post or comment. Codes expire in 30 minutes.</p>
      </div>
    `;
    await sendGenericEmail(normEmail, 'Best Hospice and Home Health verification code', html);
    res.json({ ok: true, message: 'Verification code sent.' });
  } catch (err) {
    console.error('Blog verify start failed', err);
    res.status(500).json({ error: 'Failed to send verification code' });
  }
});

// Blog: email verification confirm
app.post('/api/blog/verify/confirm', async (req, res) => {
  try {
    const { email, city, state, code } = req.body || {};
    const normEmail = normalizeEmail(email);
    const normCity = normalizeCityState(city);
    const normState = normalizeCityState(state);
    const normCode = String(code || '').trim();
    if (!normEmail || !normCity || !normState || !normCode) {
      return res.status(400).json({ error: 'Email, city, state, and code are required' });
    }
    const record = await prisma.blogEmailVerification.findFirst({
      where: {
        email: normEmail,
        city: normCity,
        state: normState,
        code: normCode,
        expiresAt: { gte: new Date() }
      },
      orderBy: { createdAt: 'desc' }
    });
    if (!record) return res.status(400).json({ error: 'Invalid or expired code' });
    await prisma.blogEmailVerification.update({
      where: { id: record.id },
      data: { verifiedAt: new Date() }
    });
    res.json({ ok: true, message: 'Email verified.' });
  } catch (err) {
    console.error('Blog verify confirm failed', err);
    res.status(500).json({ error: 'Verification failed' });
  }
});

// Blog: list posts with comment counts
app.get('/api/blog/posts', async (_req, res) => {
  try {
    const posts = await prisma.blogPost.findMany({
      orderBy: { createdAt: 'desc' },
      take: 50,
      select: {
        id: true, title: true, body: true, authorCity: true, authorState: true, createdAt: true,
        comments: { select: { id: true, body: true, authorCity: true, authorState: true, createdAt: true } }
      }
    });
    const data = posts.map((p) => ({
      id: p.id,
      title: p.title,
      body: p.body,
      authorCity: p.authorCity,
      authorState: p.authorState,
      createdAt: p.createdAt,
      commentCount: p.comments.length,
      comments: p.comments.map((c) => ({
        id: c.id,
        body: c.body,
        authorCity: c.authorCity,
        authorState: c.authorState,
        createdAt: c.createdAt
      }))
    }));
    res.json({ ok: true, posts: data });
  } catch (err) {
    console.error('Blog list failed', err);
    res.status(500).json({ error: 'Failed to load posts' });
  }
});

// Blog: create post
app.post('/api/blog/posts', async (req, res) => {
  try {
    const { title, body, email, city, state, captchaToken } = req.body || {};
    if (!title || !body) return res.status(400).json({ error: 'Title and body are required' });
    const normEmail = normalizeEmail(email);
    const normCity = normalizeCityState(city);
    const normState = normalizeCityState(state);
    if (!normEmail || !normCity || !normState) {
      return res.status(400).json({ error: 'Email, city, and state are required' });
    }
    const captchaResult = await verifyTurnstile(captchaToken, req.ip);
    if (!captchaResult.success) {
      return res.status(403).json({ error: 'Captcha verification failed.', details: captchaResult['error-codes'] || captchaResult.error });
    }
    const verified = await isEmailVerifiedForBlog(normEmail, normCity, normState);
    if (!verified) return res.status(403).json({ error: 'Email not verified for posting' });
    const post = await prisma.blogPost.create({
      data: {
        id: uuid(),
        title: String(title).trim(),
        body: String(body).trim(),
        authorEmail: normEmail,
        authorCity: normCity,
        authorState: normState
      }
    });
    res.json({ ok: true, postId: post.id });
  } catch (err) {
    console.error('Blog post create failed', err);
    res.status(500).json({ error: 'Failed to create post' });
  }
});

// Blog: create comment
app.post('/api/blog/posts/:id/comments', async (req, res) => {
  try {
    const { body, email, city, state, captchaToken } = req.body || {};
    if (!body) return res.status(400).json({ error: 'Comment is required' });
    const normEmail = normalizeEmail(email);
    const normCity = normalizeCityState(city);
    const normState = normalizeCityState(state);
    if (!normEmail || !normCity || !normState) {
      return res.status(400).json({ error: 'Email, city, and state are required' });
    }
    const captchaResult = await verifyTurnstile(captchaToken, req.ip);
    if (!captchaResult.success) {
      return res.status(403).json({ error: 'Captcha verification failed.', details: captchaResult['error-codes'] || captchaResult.error });
    }
    const verified = await isEmailVerifiedForBlog(normEmail, normCity, normState);
    if (!verified) return res.status(403).json({ error: 'Email not verified for commenting' });
    const postId = req.params.id;
    const comment = await prisma.blogComment.create({
      data: {
        id: uuid(),
        postId,
        body: String(body).trim(),
        authorEmail: normEmail,
        authorCity: normCity,
        authorState: normState
      }
    });
    res.json({ ok: true, commentId: comment.id });
  } catch (err) {
    console.error('Blog comment failed', err);
    res.status(500).json({ error: 'Failed to add comment' });
  }
});

// Admin: delete blog comment
app.delete('/api/admin/blog/comments/:id', async (req, res) => {
  const token = req.headers['x-admin-token'];
  const adminIdentifier = getAdminSession(req)
    ? 'admin_session'
    : token === ADMIN_TOKEN_DASH
      ? 'dash_token'
      : token === ADMIN_TOKEN_AUDIT
        ? 'audit_token'
        : 'unknown';
  if (!hasAdminAccess(req, ['dash', 'audit'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const commentId = req.params.id;
  try {
    const existing = await prisma.blogComment.findUnique({ where: { id: commentId } });
    if (!existing) {
      return res.status(404).json({ error: 'Comment not found' });
    }
    await prisma.blogComment.delete({ where: { id: commentId } });
    await logAdminAction(adminIdentifier, 'BLOG_COMMENT_DELETE', commentId, { postId: existing.postId }, hashIp(req.ip || ''));
    res.json({ ok: true });
  } catch (err) {
    console.error('Admin comment delete failed', err);
    res.status(500).json({ error: 'Failed to delete comment' });
  }
});

// Admin: delete blog post (and comments)
app.delete('/api/admin/blog/posts/:id', async (req, res) => {
  const token = req.headers['x-admin-token'];
  const adminIdentifier = getAdminSession(req)
    ? 'admin_session'
    : token === ADMIN_TOKEN_DASH
      ? 'dash_token'
      : token === ADMIN_TOKEN_AUDIT
        ? 'audit_token'
        : 'unknown';
  if (!hasAdminAccess(req, ['dash', 'audit'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const postId = req.params.id;
  try {
    const existing = await prisma.blogPost.findUnique({ where: { id: postId } });
    if (!existing) {
      return res.status(404).json({ error: 'Post not found' });
    }
    await prisma.$transaction([
      prisma.blogComment.deleteMany({ where: { postId } }),
      prisma.blogPost.delete({ where: { id: postId } })
    ]);
    await logAdminAction(adminIdentifier, 'BLOG_POST_DELETE', postId, { title: existing.title }, hashIp(req.ip || ''));
    res.json({ ok: true });
  } catch (err) {
    console.error('Admin blog delete failed', err);
    res.status(500).json({ error: 'Failed to delete post' });
  }
});

app.get('/api/admin/audit', async (req, res) => {
  if (!hasAdminAccess(req, ['audit'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const logs = await prisma.adminAuditLog.findMany({
    orderBy: { createdAt: 'desc' },
    take: 200
  });
  res.json(logs);
});

// Admin: provider lead details
app.get('/api/admin/providers/:id/leads', async (req, res) => {
  if (!hasAdminAccess(req, ['dash', 'audit'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const providerId = req.params.id;
  const limit = Math.min(parseInt(req.query.limit || '25', 10), 200);
  try {
    const notifs = await prisma.leadNotification.findMany({
      where: { providerId },
      orderBy: { createdAt: 'desc' },
      take: limit,
      select: {
        createdAt: true,
        lead: {
          select: {
            id: true,
            createdAt: true,
            zip: true,
            submittedBy: true,
            clientEmail: true,
            clientPhone: true,
            firstName: true,
            lastName: true
          }
        }
      }
    });
    const leads = notifs.map((n) => ({
      leadId: n.lead?.id || '',
      createdAt: n.lead?.createdAt || n.createdAt,
      zip: n.lead?.zip || '',
      submittedBy: n.lead?.submittedBy || '',
      clientEmail: n.lead?.clientEmail || '',
      clientPhone: n.lead?.clientPhone || '',
      clientName: buildClientName(n.lead?.firstName, n.lead?.lastName)
    }));
    res.json({ ok: true, leads });
  } catch (err) {
    console.error('Admin provider leads failed', err);
    res.status(500).json({ error: 'Failed to load provider leads' });
  }
});

app.post('/api/test-email', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!EMAIL_ENABLED) return res.status(500).json({ error: 'Email not configured' });
  try {
    await sendTestEmail('admin@besthospice.com');
    res.json({ ok: true });
  } catch (err) {
    console.error('Test email failed', err);
    res.status(500).json({ error: 'Test email failed' });
  }
});

const { registerDashboardAccess, ensureDashboardGrants } = require('./provider-dashboard-access');
registerDashboardAccess(app, prisma, getAdminSession);

// First-time enrollment deliberately does not reuse login or location linking.
const { createProviderEnrollment } = require('./provider-enrollment');
const providerEnrollment = createProviderEnrollment({ prisma, secret: PROVIDER_JWT_SECRET,
  hashPassword: (password) => bcrypt.hash(password, 10) });
const enrollmentHttpStatus = (status) => ({ challenge_sent: 200, enrolled: 200,
  existing_account: 200, rate_limited: 429, manual_review: 409 }[status] || 400);

app.post('/api/provider-auth/signup-start', authRateLimit, async (req, res) => {
  try {
    const outcome = await providerEnrollment.start(req.body || {});
    const { delivery, ...response } = outcome;
    if (delivery) {
      if (!EMAIL_ENABLED) return res.status(503).json({ status: 'restart_required', error: 'Email unavailable. Please try again later.' });
      await sendGenericEmail(delivery.email, 'Finish setting up your provider dashboard',
        '<p>Your provider signup code is <strong>' + delivery.code + '</strong>.</p>'
        + '<p>It expires in 20 minutes. Return to the signup page to complete enrollment.</p>');
    }
    res.status(enrollmentHttpStatus(outcome.status)).json({ ...response, error: response.message });
  } catch (_) {
    res.status(503).json({ status: 'restart_required', error: 'Signup could not be completed. Please request a new code later.' });
  }
});

app.post('/api/provider-auth/complete', authRateLimit, async (req, res) => {
  try {
    const outcome = await providerEnrollment.complete(req.body || {});
    if (outcome.status === 'enrolled') {
      const token = jwt.sign({ sub: outcome.accountId }, PROVIDER_JWT_SECRET, { expiresIn: '7d' });
      return res.json({ ok: true, status: 'enrolled', token });
    }
    res.status(enrollmentHttpStatus(outcome.status)).json({ status: outcome.status, error: outcome.message });
  } catch (_) {
    res.status(409).json({ status: 'restart_required', error: 'Signup could not be completed. Please request a new code.' });
  }
});

// Add Location never uses getProviderContext: that helper may save activeProviderId.
app.get('/api/provider-auth/add-location/targets', requireProviderAuth, async (req, res) => {
  try {
    const outcome = await providerEnrollment.targets(req.providerUserId);
    res.status(outcome.status === 'ok' ? 200 : 403).json(outcome);
  } catch (_) { res.status(503).json({ error: 'Locations could not be loaded.' }); }
});

app.post('/api/provider-auth/add-location/start', requireProviderAuth, authRateLimit, async (req, res) => {
  try {
    const { delivery, ...outcome } = await providerEnrollment.startAddLocation(req.providerUserId, req.body || {});
    if (delivery) {
      if (!EMAIL_ENABLED) return res.status(503).json({ status: 'restart_required', error: 'Email unavailable. Please try later.' });
      await sendGenericEmail(delivery.email, 'Verify your additional provider location',
        '<p>Your Add Location code is <strong>' + delivery.code + '</strong>.</p>'
        + '<p>It expires in 20 minutes. Return to the dashboard to complete verification for the selected location.</p>');
    }
    const status = ['challenge_sent', 'already_associated'].includes(outcome.status) ? 200
      : outcome.status === 'unauthorized' ? 403 : enrollmentHttpStatus(outcome.status);
    res.status(status).json({ ...outcome, error: outcome.message });
  } catch (_) { res.status(503).json({ status: 'restart_required', error: 'Could not send a code. Please try again later.' }); }
});

app.post('/api/provider-auth/add-location/complete', requireProviderAuth, authRateLimit, async (req, res) => {
  try {
    const outcome = await providerEnrollment.completeAddLocation(req.providerUserId, req.body || {});
    const status = ['associated', 'already_associated'].includes(outcome.status) ? 200
      : outcome.status === 'unauthorized' ? 403 : enrollmentHttpStatus(outcome.status);
    res.status(status).json({ ...outcome, error: outcome.message });
  } catch (_) { res.status(409).json({ status: 'restart_required', error: 'Location could not be added. Please restart verification.' }); }
});

// Provider auth: login
app.post('/api/provider-auth/login', authRateLimit, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const { email, password, providerId } = req.body || {};
  if (typeof email !== 'string' || !email.trim() || typeof password !== 'string' || !password) {
    return res.status(400).json({ error: 'Enter your email and password.' });
  }
  try {
    const user = await prisma.providerUser.findUnique({
      where: { email: email.trim().toLowerCase() },
      select: { id: true, passwordHash: true, activeProviderId: true, emailVerifiedAt: true,
        links: { select: { providerId: true }, orderBy: { createdAt: 'asc' } } }
    });
    if (!user?.passwordHash || !await bcrypt.compare(password, user.passwordHash)) {
      return res.status(401).json({ error: 'Check your email and password and try again.' });
    }
    // Older clients still supply a listing. Never accept an unlinked selection.
    const ids = user.links.map(l => l.providerId);
    // A previously revoked user can verify a new invitation with their own
    // password. No location data is available until mailbox verification.
    if (!ids.length && providerId === undefined && user.emailVerifiedAt) {
      const pending = await providerEnrollment.targets(user.id);
      if (pending.providers?.length) {
        const token = jwt.sign({ sub: user.id }, PROVIDER_JWT_SECRET, { expiresIn: '7d' });
        return res.json({ ok: true, token, locationCount: 0, needsVerification: true });
      }
    }
    if (!ids.length || (providerId !== undefined && !ids.includes(providerId))) {
      return res.status(403).json({ error: 'This account has no access to that location. Please contact support.' });
    }
    const active = providerId ?? (ids.includes(user.activeProviderId) ? user.activeProviderId : ids[0]);
    if (active !== user.activeProviderId) {
      await prisma.providerUser.update({ where: { id: user.id }, data: { activeProviderId: active } });
    }
    const token = jwt.sign({ sub: user.id }, PROVIDER_JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, token, locationCount: ids.length });
  } catch (err) {
    console.error('Login failed', err);
    res.status(500).json({ error: 'Login failed' });
  }
});

// PUBLIC list of providers. Every current consumer (index.html, hospice-az.html,
// home-care-az.html, home-care-landing.html, home-care-search.html) uses it only
// for the "N providers" count badge, so internal accounts must stay excluded or
// they would inflate a public figure.
//
// This is NOT the dashboard selector. That moved to /api/provider-auth/providers
// precisely so this endpoint could stay fail-closed.
app.get('/api/public/providers', async (_req, res) => {
  const providers = await prisma.provider.findMany({
    where: PUBLIC_PROVIDER_WHERE,
    orderBy: { name: 'asc' },
    select: { id: true, name: true, email: true }
  });
  res.json({ providers });
});

// ACCOUNT-SELECTION BOOTSTRAP for the provider dashboard. NOT a public directory.
//
// Deliberately unauthenticated, and it cannot be otherwise: provider-dashboard.html
// needs a providerId for /api/provider-auth/signup-start, so the list
// must be fetchable before any credential
// exists. Authenticating it would make first-time signup impossible.
//
// Keep the original id/name selector, including internal operators. Only
// public listings contribute city, state and ZIP to the optional filters.
// Contact details, approval records and login addresses never enter this feed.
async function publicOfficeLocations() {
  const rows = await prisma.provider.findMany({
    where: PUBLIC_PROVIDER_WHERE,
    select: { id: true, city: true, state: true, zip: true }
  });
  return rows.map(({ id, city, state, zip }) => {
    const code = (stateCodeFromName(state) || state).trim().toUpperCase();
    return { id, city: city.trim(), state: code, stateName: normalizeStateLabel(code), zip: zip.trim() };
  });
}

app.get('/api/provider-auth/providers', async (req, res) => {
  try {
    const providers = await prisma.provider.findMany({
      orderBy: { name: 'asc' },
      select: { id: true, name: true }
    });
    if (req.query.locations === '1') return res.json({ providers, locations: await publicOfficeLocations() });
    res.json({ providers });
  } catch {
    res.status(503).json({ error: 'Unable to load provider locations.' });
  }
});

// Public provider data for search results page
// The provider directory that feeds consumer lead matching, and its ONLY consumer
// is search-results.js. It therefore applies the SAME eligibility rule as
// /api/notify, so families are never shown a "Partner" card for an agency the
// server would then refuse to notify. Geography stays client-side here because
// the browser needs distances for the map and the ordering.
//
// This restriction deliberately does NOT extend to /api/public/providers, which
// is the marketing/directory feed for the home page and the state landing pages -
// a provider who has paused lead intake should still appear in the directory.
app.get('/api/search/providers', async (_req, res) => {
  try {
    const providers = await prisma.provider.findMany({
      where: { ...PUBLIC_PROVIDER_WHERE, ...CONSUMER_LEAD_ELIGIBLE_WHERE },
      orderBy: { name: 'asc' },
      select: {
        id: true, name: true, email: true, phone: true, website: true,
        address: true, city: true, state: true, zip: true,
        lat: true, lon: true, serviceRadiusKm: true,
        serviceZipCodes: true, careType: true
      }
    });
    res.json({ providers });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load providers' });
  }
});

// Scope comes only from current account links. Viewing a group never switches the active office.
app.get('/api/provider/overview', requireProviderAuth, async (req, res) => {
  res.set('Cache-Control', 'private, no-store');
  try {
    const data = await buildPortfolio(prisma, req.providerUserId, {
      quality: CMS_QUALITY_INTELLIGENCE_ENABLED ? buildProviderCmsQuality : null,
      funnel: PROVIDER_FUNNEL_V1_ENABLED
    });
    if (!data) return res.status(403).json({ error: 'No linked locations. Contact support for help.' });
    res.json(data);
  } catch {
    res.status(503).json({ error: 'We could not load your locations. Please try again.' });
  }
});

// List provider locations for logged-in user
app.get('/api/provider/locations', requireProviderAuth, async (req, res) => {
  const user = await prisma.providerUser.findUnique({
    where: { id: req.providerUserId },
    include: { links: { include: { provider: true } } }
  });
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const providers = (user.links || []).map((l) => ({
    id: l.provider.id,
    name: l.provider.name,
    address: l.provider.address,
    city: l.provider.city, state: l.provider.state,
    email: l.provider.email,
    checkoutBlock: checkoutBlock(l.provider, isInternalProvider)
  }));
  res.set('Cache-Control', 'no-store');
  res.json({ providers, activeProviderId: user.activeProviderId });
});

// Select active provider for logged-in user
app.post('/api/provider/select', requireProviderAuth, async (req, res) => {
  const { providerId } = req.body || {};
  if (!providerId) return res.status(400).json({ error: 'providerId required' });
  const link = await prisma.providerUserProvider.findFirst({
    where: { providerUserId: req.providerUserId, providerId }
  });
  if (!link) return res.status(403).json({ error: 'Not linked to that provider' });
  await prisma.providerUser.update({ where: { id: req.providerUserId }, data: { activeProviderId: providerId } });
  res.json({ ok: true });
});

// Provider leads count since date
app.get('/api/provider/leads/count', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const sinceParam = req.query.since;
    const since = sinceParam ? new Date(String(sinceParam)) : null;
    if (!since || isNaN(since.getTime())) return res.status(400).json({ error: 'Invalid since date' });

    const notifications = await prisma.leadNotification.findMany({
      where: { providerId: ctx.providerId, createdAt: { gte: since } },
      select: { leadId: true }
    });
    const distinctLeadIds = new Set(notifications.map((n) => n.leadId));
    await logAdminAction('provider_user', 'PROVIDER_AI_LEAD_COUNT', ctx.providerId, { since: since.toISOString() }, hashIp(req.ip || ''));
    res.json({ ok: true, since: since.toISOString().split('T')[0], count: distinctLeadIds.size });
  } catch (err) {
    console.error('Lead count failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider leads list since date (safe fields only, paginated)
app.get('/api/provider/leads', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const sinceParam = req.query.since;
    const limit = Math.min(parseInt(req.query.limit || '10', 10), 200);
    const page = Math.max(parseInt(req.query.page || '1', 10), 1);
    const skip = (page - 1) * limit;
    const since = sinceParam === 'all' ? new Date(0) : sinceParam ? new Date(String(sinceParam)) : null;
    if (!since || isNaN(since.getTime())) return res.status(400).json({ error: 'Invalid since date' });

    const intent = req.query.intent ?? 'all';
    if (!['all', 'standard', 'high_intent', 'unknown'].includes(intent)) return res.status(400).json({ error: 'Invalid intent' });
    // Only use records for this location. Preserve requests predating the two-step
    // form without treating missing evidence as a decision to skip it.
    const history = await prisma.$queryRaw`
      WITH visible AS (
        SELECT "leadId", MAX("createdAt") AS latest
        FROM "LeadNotification"
        WHERE "providerId" = ${ctx.providerId} AND "createdAt" >= ${since}
        GROUP BY "leadId"
      )
      SELECT v."leadId", CASE
        WHEN BOOL_OR(j.payload->>'notificationType' = 'details'
          AND COALESCE(j.payload->>'additionalDetailsCompleted', 'true') = 'true') THEN 'high_intent'
        WHEN BOOL_OR(j.payload->>'notificationType' = 'initial') THEN 'standard'
        ELSE 'unknown' END AS intent
      FROM visible v
      LEFT JOIN "NotificationJob" j ON j."leadId" = v."leadId" AND j."providerId" = ${ctx.providerId}
        AND COALESCE(j.payload->>'jobType', '') <> 'lead_status_nudge'
      GROUP BY v."leadId", v.latest
      ORDER BY v.latest DESC, v."leadId"
    `;
    const intentCounts = { all: history.length, standard: 0, high_intent: 0, unknown: 0 };
    for (const row of history) intentCounts[row.intent]++;
    const matching = intent === 'all' ? history : history.filter(row => row.intent === intent);
    const total = matching.length;
    const pageRows = matching.slice(skip, skip + limit);
    const leadIds = pageRows.map(row => row.leadId);
    const intentById = new Map(pageRows.map(row => [row.leadId, row.intent]));

    const leadRows = leadIds.length
      ? await prisma.lead.findMany({
          where: { id: { in: leadIds } },
          select: {
            id: true,
            createdAt: true,
            zip: true,
            submittedBy: true,
            clientEmail: true,
            clientPhone: true,
            firstName: true,
            lastName: true
          }
        })
      : [];
    const leadById = new Map(leadRows.map((l) => [l.id, l]));
    const outcomes = leadIds.length
      ? await prisma.leadOutcome.findMany({
          where: { providerId: ctx.providerId, leadId: { in: leadIds } },
          select: { leadId: true, status: true, firstResponseAt: true, lastStatusChangedAt: true }
        })
      : [];
    const outcomeByLeadId = new Map(outcomes.map((o) => [o.leadId, o]));

    const leads = leadIds.map((id) => leadById.get(id)).filter(Boolean).map((l) => {
      const outcome = outcomeByLeadId.get(l.id);
      const status = normalizeLeadOutcomeStatus(outcome?.status) || 'new';
      return {
        leadId: l.id,
        intent: intentById.get(l.id),
        createdAt: l.createdAt,
        zip: l.zip,
        submittedBy: l.submittedBy,
        clientEmail: l.clientEmail || '',
        clientPhone: l.clientPhone || '',
        clientName: [l.firstName, l.lastName].filter(Boolean).join(' ').trim(),
        outcomeStatus: status,
        outcomeStatusLabel: leadOutcomeLabel(status),
        outcomeUpdatedAt: outcome?.lastStatusChangedAt || l.createdAt,
        firstResponseAt: outcome?.firstResponseAt || null
      };
    });
    await logAdminAction('provider_user', 'PROVIDER_AI_LEAD_LIST', ctx.providerId, { since: since.toISOString(), returned: leads.length }, hashIp(req.ip || ''));
    res.json({ ok: true, since: sinceParam === 'all' ? 'all' : since.toISOString().split('T')[0], leads, total, intentCounts, page, pageSize: limit });
  } catch (err) {
    console.error('Lead list failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.patch('/api/provider/leads/:leadId/status', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const leadId = String(req.params.leadId || '').trim();
    const nextStatus = normalizeLeadOutcomeStatus(req.body?.status);
    if (!leadId) return res.status(400).json({ error: 'leadId required' });
    if (!nextStatus) return res.status(400).json({ error: 'Invalid status' });

    const notification = await prisma.leadNotification.findFirst({
      where: { providerId: ctx.providerId, leadId },
      select: { id: true }
    });
    if (!notification) return res.status(404).json({ error: 'Lead not found for this provider' });

    const updated = await upsertLeadOutcomeStatus({
      leadId,
      providerId: ctx.providerId,
      nextStatus,
      changedBy: 'provider_dashboard'
    });

    await logAdminAction(
      'provider_user',
      'PROVIDER_LEAD_STATUS_UPDATE',
      ctx.providerId,
      { leadId, status: nextStatus },
      hashIp(req.ip || '')
    );

    res.json({
      ok: true,
      leadId,
      status: normalizeLeadOutcomeStatus(updated.status) || 'new',
      statusLabel: leadOutcomeLabel(updated.status),
      updatedAt: updated.lastStatusChangedAt,
      firstResponseAt: updated.firstResponseAt || null
    });
  } catch (err) {
    console.error('Provider lead status update failed', err);
    res.status(500).json({ error: 'Could not update lead status' });
  }
});

app.get('/api/provider/lead-status/quick', async (req, res) => {
  const token = String(req.query.token || '').trim();
  if (!token) return res.status(400).send('Missing token.');

  try {
    const payload = jwt.verify(token, LEAD_STATUS_SIGNING_SECRET);
    if (!payload || payload.type !== 'lead_status_action') {
      return res.status(400).send('Invalid token.');
    }
    const leadId = String(payload.leadId || '').trim();
    const providerId = String(payload.providerId || '').trim();
    const nextStatus = normalizeLeadOutcomeStatus(payload.status);
    if (!leadId || !providerId || !nextStatus) {
      return res.status(400).send('Invalid status action.');
    }

    const notification = await prisma.leadNotification.findFirst({
      where: { leadId, providerId },
      select: { id: true }
    });
    if (!notification) {
      return res.status(404).send('Lead was not found for this provider.');
    }

    const updated = await upsertLeadOutcomeStatus({
      leadId,
      providerId,
      nextStatus,
      changedBy: 'email_quick_link'
    });

    const statusText = leadOutcomeLabel(updated.status);
    res.set('Content-Type', 'text/html; charset=utf-8');
    return res.send(`
      <!doctype html>
      <html lang="en">
      <head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/></head>
      <body style="font-family:Arial,sans-serif;padding:24px;color:#0f172a;">
        <h2 style="margin:0 0 10px;">Lead status updated</h2>
        <p style="margin:0 0 12px;">This lead is now marked as <strong>${statusText}</strong>.</p>
        <p style="margin:0 0 18px;">You can continue managing lead updates in your provider dashboard.</p>
        <a href="${CANONICAL_DOMAIN}/provider-dashboard-home.html" style="display:inline-block;padding:10px 14px;border-radius:10px;background:#0f766e;color:#fff;text-decoration:none;font-weight:700;">Open Provider Dashboard</a>
      </body>
      </html>
    `);
  } catch (err) {
    return res.status(400).send('Link expired or invalid.');
  }
});

// Provider metrics in date range
app.get('/api/provider/metrics', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const startParam = req.query.start;
    const endParam = req.query.end;
    const start = startParam ? new Date(String(startParam)) : null;
    const end = endParam ? new Date(String(endParam)) : null;
    if (!start || isNaN(start.getTime()) || !end || isNaN(end.getTime())) {
      return res.status(400).json({ error: 'Invalid start/end date' });
    }

    const [impressions, leadNotifications] = await Promise.all([
      prisma.providerImpression.count({
        where: { providerId: ctx.providerId, createdAt: { gte: start, lte: end } }
      }),
      prisma.leadNotification.findMany({
        where: { providerId: ctx.providerId, createdAt: { gte: start, lte: end } },
        select: { leadId: true, status: true }
      })
    ]);
    // Canonical, matching Provider Funnel V1: distinct provider-lead pairs.
    const { emailsSent, leadsGenerated } = countNotifiedPairs(leadNotifications);

    await logAdminAction(
      'provider_user',
      'PROVIDER_AI_METRICS',
      ctx.providerId,
      { start: start.toISOString(), end: end.toISOString() },
      hashIp(req.ip || '')
    );
    res.json({
      ok: true,
      start: start.toISOString().split('T')[0],
      end: end.toISOString().split('T')[0],
      impressions,
      emailsSent,
      leadsGenerated
    });
  } catch (err) {
    console.error('Provider metrics failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider spend since date, priced from the provider's plan tier
app.get('/api/provider/spend', requireProviderAuth, async (req, res) => {
  try {
    const sinceParam = req.query.since;
    const since = sinceParam ? new Date(String(sinceParam)) : null;
    if (!since || isNaN(since.getTime())) return res.status(400).json({ error: 'Invalid since date' });
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    const today = new Date();
    const diffDays = Math.max(0, (today - since) / (1000 * 60 * 60 * 24));
    const months = Math.max(1, Math.ceil(diffDays / 30));
    // What Stripe actually bills them, so Enterprise multi-location
    // subscribers are not shown the single-location Partner rate.
    const monthlyRate = await providerRateById(ctx.provider?.id);
    const totalSpend = months * monthlyRate;
    res.json({
      ok: true,
      since: since.toISOString().split('T')[0],
      monthlyRate,
      months,
      totalSpend
    });
  } catch (err) {
    console.error('Provider spend failed', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Provider auth: link account to a provider via login email
app.post('/api/provider-auth/link', requireProviderAuth, async (req, res) => {
  const { providerEmail } = req.body || {};
  if (!providerEmail) return res.status(400).json({ error: 'providerEmail required' });
  try {
    const user = await prisma.providerUser.findUnique({ where: { id: req.providerUserId } });
    if (!user) return res.status(401).json({ error: 'Unauthorized' });
    const provider = await prisma.provider.findFirst({
      where: {
        OR: [
          { providerLoginEmail: { equals: providerEmail.trim(), mode: 'insensitive' } },
          { email: { equals: providerEmail.trim(), mode: 'insensitive' } }
        ]
      }
    });
    if (!provider) return res.status(404).json({ error: 'Provider with that email not found' });
    // prevent linking to a different provider if already linked
    if (user.providerId && user.providerId !== provider.id) {
      return res.status(400).json({ error: 'Account already linked to a different provider' });
    }
    await prisma.providerUser.update({
      where: { id: user.id },
      data: { providerId: provider.id }
    });
    res.json({ ok: true, providerId: provider.id, providerName: provider.name });
  } catch (err) {
    console.error('Link failed', err);
    res.status(500).json({ error: 'Link failed' });
  }
});

// Provider dashboard metrics
app.get('/api/provider-dashboard/metrics', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    if (!ctx.providerId || !ctx.provider) {
      return res.status(400).json({ error: 'No provider linked yet' });
    }
    const providerId = ctx.providerId;
    await ensureProviderStripeColumns();
    // totalNotifications is rendered as "Referrals Sent to You" and multiplied by
    // the provider's own revenue-per-client input, so the raw row count was not
    // merely inconsistent with Provider Funnel V1 - it overstated a dollar
    // figure. It is the SAME quantity as "Referrals sent" and resolves through
    // the same canonical definition. Impressions are deliberately untouched: an
    // impression is one appearance in results, which is a different thing from
    // one family matched, and no reconciliation was asked for or is implied.
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const [sentNotifications, totalImpressions, impressions30d] = await Promise.all([
      prisma.leadNotification.findMany({
        where: { providerId, status: 'sent' },
        select: { leadId: true, status: true, createdAt: true }
      }),
      prisma.providerImpression.count({ where: { providerId } }),
      prisma.providerImpression.count({ where: { providerId, createdAt: { gte: thirtyDaysAgo } } })
    ]);
    const totalNotifications = countNotifiedPairs(sentNotifications).emailsSent;
    const notifications30d = countNotifiedPairs(
      sentNotifications.filter((n) => n.createdAt >= thirtyDaysAgo)
    ).emailsSent;
    // The Stripe columns are added by raw SQL, so the typed client cannot see them.
    const subRows = await prisma.$queryRaw`
      SELECT "subscriptionStatus", "currentPeriodEnd", "stripeSubscriptionId", "subscriptionMonthlyCents"
      FROM "Provider" WHERE "id" = ${providerId} LIMIT 1
    `;
    const subRow = subRows?.[0] || {};
    const subscriptionStatus = subRow.subscriptionStatus || null;

    res.json({
      ok: true,
      provider: {
        id: ctx.provider.id,
        name: ctx.provider.name,
        email: ctx.provider.email,
        planTier: ctx.provider.planTier || 'verified',
        qualityWork: CMS_QUALITY_INTELLIGENCE_ENABLED && ctx.provider.careType === 'hospice',
        serviceRadiusKm: ctx.provider.serviceRadiusKm || 0,
        serviceZipCodes: ctx.provider.serviceZipCodes || null,
        // Self-editable via PATCH /api/provider/profile. `street` is derived by
        // stripping the ", city, ST zip" suffix that address is stored with, so
        // the form can show the street on its own.
        phone: ctx.provider.phone || '',
        website: ctx.provider.website || '',
        secondaryContactEmail: ctx.provider.secondaryContactEmail || '',
        address: ctx.provider.address || '',
        street: (() => {
          const full = String(ctx.provider.address || '').trim();
          const suffix = `, ${ctx.provider.city || ''}, ${ctx.provider.state || ''} ${ctx.provider.zip || ''}`;
          return full.endsWith(suffix) ? full.slice(0, -suffix.length) : full;
        })(),
        city: ctx.provider.city || '',
        state: ctx.provider.state || '',
        zip: ctx.provider.zip || ''
      },
      subscription: {
        status: subscriptionStatus,
        state: subscriptionBannerState(subscriptionStatus),
        currentPeriodEnd: subRow.currentPeriodEnd || null,
        hasSubscription: Boolean(subRow.stripeSubscriptionId),
        // What Stripe bills, so the dashboard shows an Enterprise subscriber
        // their real rate rather than the Partner price.
        monthlyRate: Number(subRow.subscriptionMonthlyCents) > 0
          ? Number(subRow.subscriptionMonthlyCents) / 100
          : PROVIDER_MONTHLY_RATE
      },
      metrics: {
        totalNotifications,
        totalImpressions,
        notifications30d,
        impressions30d
      }
    });
  } catch (err) {
    console.error('Metrics failed', err);
    res.status(500).json({ error: 'Metrics failed' });
  }
});

// AI chat endpoint (rich intents for client and provider)
// ---------- Abel AI Chat (Claude-powered) ----------

const ABEL_PROVIDER_TOOLS = [
  {
    name: 'get_lead_count',
    description: 'Get the number of leads for this provider, optionally since a specific date.',
    input_schema: {
      type: 'object',
      properties: {
        since_date: { type: 'string', description: 'ISO date (YYYY-MM-DD). Omit for all-time count.' }
      },
      required: []
    }
  },
  {
    name: 'get_lead_list',
    description: 'Get a list of recent leads for this provider.',
    input_schema: {
      type: 'object',
      properties: {
        since_date: { type: 'string', description: 'ISO date (YYYY-MM-DD). Defaults to 30 days ago.' },
        limit: { type: 'number', description: 'Max leads to return. Defaults to 20, max 50.' }
      },
      required: []
    }
  },
  {
    name: 'get_metrics',
    description: 'Get performance metrics: impressions, emails sent, and leads generated for a date range.',
    input_schema: {
      type: 'object',
      properties: {
        start_date: { type: 'string', description: 'Start date (YYYY-MM-DD). Defaults to 30 days ago.' },
        end_date: { type: 'string', description: 'End date (YYYY-MM-DD). Defaults to today.' }
      },
      required: []
    }
  },
  {
    name: 'get_spend_estimate',
    description: 'Get estimated subscription spend on Best Hospice and Home Health since a date.',
    input_schema: {
      type: 'object',
      properties: {
        since_date: { type: 'string', description: 'ISO date. Defaults to 30 days ago.' }
      },
      required: []
    }
  },
  {
    name: 'get_revenue_estimate',
    description: 'Estimate revenue and ROI. Ask the provider for their own numbers first; every parameter is optional and falls back to a stated default.',
    input_schema: {
      type: 'object',
      properties: {
        revenue_per_client_per_month: { type: 'number', description: 'What one admitted client is worth per month to this provider.' },
        months_per_client: { type: 'number', description: 'Average months a client stays on service.' },
        converted_clients: { type: 'number', description: 'How many of the leads sent actually became clients. Defaults to admin-confirmed admissions.' }
      },
      required: []
    }
  },
  {
    name: 'get_account_info',
    description: 'Get the provider account info: name, email, plan status, provider ID.',
    input_schema: { type: 'object', properties: {}, required: [] }
  }
];

async function executeAbelTool(toolName, toolInput, providerCtx) {
  const providerId = providerCtx.providerId;
  const iso = (d) => d.toISOString().split('T')[0];
  const parseDate = (str, defaultDaysAgo = 30) => {
    if (!str) return new Date(Date.now() - defaultDaysAgo * 24 * 60 * 60 * 1000);
    const d = new Date(str);
    return isNaN(d.getTime()) ? new Date(Date.now() - defaultDaysAgo * 24 * 60 * 60 * 1000) : d;
  };

  const leadCountSince = async (sinceDate) => {
    const notifs = await prisma.leadNotification.findMany({
      where: { providerId, createdAt: { gte: sinceDate } },
      select: { leadId: true }
    });
    return new Set(notifs.map((n) => n.leadId)).size;
  };
  const leadCountAll = async () => {
    const notifs = await prisma.leadNotification.findMany({ where: { providerId }, select: { leadId: true } });
    return new Set(notifs.map((n) => n.leadId)).size;
  };
  const leadListSince = async (sinceDate, limit = 20) => {
    const notifs = await prisma.leadNotification.findMany({
      where: { providerId, createdAt: { gte: sinceDate } },
      orderBy: { createdAt: 'desc' },
      take: Math.min(limit, 50),
      select: { lead: { select: { id: true, createdAt: true, zip: true, submittedBy: true } } }
    });
    return notifs.map((n) => n.lead).filter(Boolean)
      .map((l) => ({ leadId: l.id, createdAt: l.createdAt, zip: l.zip, submittedBy: l.submittedBy }));
  };
  const metricsRange = async (start, end) => {
    const [impressions, leadNotifications] = await Promise.all([
      prisma.providerImpression.count({ where: { providerId, createdAt: { gte: start, lte: end } } }),
      prisma.leadNotification.findMany({ where: { providerId, createdAt: { gte: start, lte: end } }, select: { leadId: true, status: true } })
    ]);
    // The assistant quotes this count verbatim to the provider, so it must
    // resolve the same definition the dashboard and the funnel do.
    return { impressions, ...countNotifiedPairs(leadNotifications) };
  };
  const spendSince = async (sinceDate) => {
    const diffDays = Math.max(0, (Date.now() - sinceDate.getTime()) / (1000 * 60 * 60 * 24));
    const months = Math.max(1, Math.ceil(diffDays / 30));
    const monthlyRate = await providerRateById(providerId);
    return { monthlyRate, months, totalSpend: months * monthlyRate };
  };

  switch (toolName) {
    case 'get_lead_count': {
      const countAll = await leadCountAll();
      if (toolInput.since_date) {
        const sinceDate = parseDate(toolInput.since_date);
        const countSince = await leadCountSince(sinceDate);
        return `Leads since ${toolInput.since_date}: ${countSince}. All-time leads: ${countAll}.`;
      }
      return `All-time leads: ${countAll}.`;
    }
    case 'get_lead_list': {
      const sinceDate = parseDate(toolInput.since_date, 30);
      const leads = await leadListSince(sinceDate, toolInput.limit || 20);
      return JSON.stringify({ since: iso(sinceDate), count: leads.length, leads });
    }
    case 'get_metrics': {
      const start = parseDate(toolInput.start_date, 30);
      const end = toolInput.end_date ? new Date(toolInput.end_date) : new Date();
      const m = await metricsRange(start, end);
      // "Referral matches" not "Impressions": a ProviderImpression row is
      // written only by /api/notify, from the providers a family request was
      // routed to, so it counts MATCH EVENTS and can exceed the number of
      // families. The funnel's "Families matched" is the DISTINCT count of the
      // same thing, and the two labels have to be tellable apart.
      //
      // leadsGenerated is no longer quoted. It counts every provider-lead pair
      // we tried to notify, so it differs from referrals sent only when a
      // delivery failed - and no notification has ever failed in production,
      // which made this sentence print one number twice under two names. The
      // API field is unchanged for any existing consumer; only the sentence a
      // provider reads was consolidated. Undelivered referrals are reported by
      // the funnel module, which has the precise definition for them.
      return `From ${iso(start)} to ${iso(end)}: Referral matches: ${m.impressions}, Referrals sent: ${m.emailsSent}.`;
    }
    case 'get_spend_estimate': {
      const sinceDate = parseDate(toolInput.since_date, 30);
      const spend = await spendSince(sinceDate);
      return `Estimated spend since ${iso(sinceDate)}: $${spend.totalSpend.toLocaleString()} ($${spend.monthlyRate}/month × ${spend.months} months).`;
    }
    case 'get_revenue_estimate': {
      const countAll = await leadCountAll();
      const admits = await providerAdmittedCount(providerId);

      const perMonthRaw = Number(toolInput?.revenue_per_client_per_month);
      const monthsRaw = Number(toolInput?.months_per_client);
      const convertedRaw = Number(toolInput?.converted_clients);

      const perMonthGiven = Number.isFinite(perMonthRaw) && perMonthRaw > 0;
      const monthsGiven = Number.isFinite(monthsRaw) && monthsRaw > 0;
      const convertedGiven = Number.isFinite(convertedRaw) && convertedRaw >= 0;

      const perMonth = perMonthGiven ? perMonthRaw : DEFAULT_REVENUE_PER_CLIENT_MONTH;
      const months = monthsGiven ? monthsRaw : DEFAULT_MONTHS_PER_CLIENT;
      const converted = convertedGiven ? convertedRaw : admits;
      const clientValue = perMonth * months;

      const estimatedRevenue = converted * clientValue;
      const potentialRevenue = countAll * clientValue;
      const firstNotif = await prisma.leadNotification.findFirst({
        where: { providerId }, orderBy: { createdAt: 'asc' }, select: { createdAt: true }
      });
      const sinceDate = firstNotif?.createdAt ? new Date(firstNotif.createdAt) : new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      const spend = await spendSince(sinceDate);
      const net = estimatedRevenue - spend.totalSpend;

      const assumed = [];
      if (!perMonthGiven) assumed.push(`revenue per client per month ($${perMonth.toLocaleString()})`);
      if (!monthsGiven) assumed.push(`average months per client (${months})`);
      if (!convertedGiven) assumed.push(`converted clients (${converted}, from admin-confirmed admissions)`);

      return JSON.stringify({
        leadsSent: countAll,
        confirmedAdmissions: admits,
        convertedClientsUsed: converted,
        revenuePerClientPerMonth: perMonth,
        monthsPerClient: months,
        valuePerClient: clientValue,
        estimatedRevenue,
        potentialRevenueIfAllConverted: potentialRevenue,
        monthlySubscription: spend.monthlyRate,
        monthsBilled: spend.months,
        estimatedSpend: spend.totalSpend,
        estimatedNet: net,
        assumedDefaultsFor: assumed,
        note: assumed.length
          ? 'Tell the provider which figures were assumed and offer to recalculate with their own numbers.'
          : 'All figures came from the provider.'
      });
    }
    case 'get_account_info': {
      return JSON.stringify({
        providerId: providerCtx.providerId,
        providerName: providerCtx.provider?.name || '',
        providerEmail: providerCtx.provider?.email || '',
        planStatus: providerCtx.provider?.planStatus || 'active'
      });
    }
    default:
      return 'Unknown tool.';
  }
}

async function handleAbelWithClaude(req, res) {
  const { message, turnstileToken, history = [] } = req.body || {};
  const text = String(message || '').trim();

  if (maybePhi(text)) {
    return res.json({
      reply: "Please don't share private medical details here. Best Hospice and Home Health connects you with licensed providers who can handle that information securely.",
      navigateTo: null,
      navigateLabel: null
    });
  }

  // Only JWT validation can set provider_authed — never keyword guessing
  let providerCtx = null;
  const auth = req.headers['authorization'];
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    try {
      const payload = jwt.verify(auth.slice(7), PROVIDER_JWT_SECRET);
      providerCtx = await getProviderContext(payload.sub);
    } catch (_err) { /* invalid token — treat as client */ }
  }

  let mode = providerCtx ? 'provider_authed' : 'client';

  // If the user has identified as a provider in this conversation, shift context even without a JWT
  if (mode === 'client') {
    const allText = (Array.isArray(history) ? history : []).map((m) => String(m.content || '')).join(' ') + ' ' + text;
    if (/\b(i am a provider|i'?m a provider|im a provider|we are a provider|we'?re a provider|i run a hospice|i own a hospice|my agency|our agency|my hospice|our hospice|i represent a|we represent a)\b/i.test(allText)) {
      mode = 'provider_public';
    }
  }

  if (mode === 'client' && !TURNSTILE_BYPASS && TURNSTILE_SECRET_KEY) {
    const captcha = await verifyTurnstile(turnstileToken, req.ip);
    if (!captcha.success) return res.status(403).json({ error: 'Captcha verification failed.' });
  }

  // IP rate limit — skip for authenticated providers (paying customers)
  if (mode !== 'provider_authed') {
    const ipHash = hashIp(req.ip || '');
    if (!checkChatRateLimit(ipHash)) {
      return res.status(429).json({ error: 'Too many messages. Please try again in an hour.' });
    }
  }

  const NAV_INSTRUCTION = `
NAVIGATION: When your response would benefit from sending the user to a specific page, append exactly one line at the very end in this format (nothing after it):
[NAVIGATE:/path/here|Friendly button label]

Available pages and when to use them:
- [NAVIGATE:/index.html|Find care] for families looking for a provider or requesting a call
- [NAVIGATE:/provider-dashboard.html|Provider login] — provider login, signing in, creating a provider account
- [NAVIGATE:/education.html|Learn about care options] — general education about care types
- [NAVIGATE:/why.html|About Best Hospice] — about the platform, mission, how it works
- [NAVIGATE:/contact.html|Contact us] — contact, questions for the team
- [NAVIGATE:/compare-hospices.html|Compare hospices by ZIP] for public Medicare survey comparisons
- [NAVIGATE:/locations.html|View all locations] — what states/cities are covered
- [NAVIGATE:/faq-blog.html|FAQ & Blog] — frequently asked questions, blog posts
State pages (use when user asks about a specific state):
- [NAVIGATE:/states/arizona.html|Hospice providers in Arizona]
- [NAVIGATE:/states/texas.html|Hospice providers in Texas]
- [NAVIGATE:/states/california.html|Hospice providers in California]
- [NAVIGATE:/states/georgia.html|Hospice providers in Georgia]
- [NAVIGATE:/states/alabama.html|Hospice providers in Alabama]
- [NAVIGATE:/states/colorado.html|Hospice providers in Colorado]
- [NAVIGATE:/states/maryland.html|Hospice providers in Maryland]
- [NAVIGATE:/states/new-jersey.html|Hospice providers in New Jersey]
- [NAVIGATE:/states/pennsylvania.html|Hospice providers in Pennsylvania]
- [NAVIGATE:/states/south-carolina.html|Hospice providers in South Carolina]
- [NAVIGATE:/states/tennessee.html|Hospice providers in Tennessee]
- [NAVIGATE:/states/utah.html|Hospice providers in Utah]
- [NAVIGATE:/states/virginia.html|Hospice providers in Virginia]
- [NAVIGATE:/states/west-virginia.html|Hospice providers in West Virginia]
Guide pages (use when the topic matches):
- [NAVIGATE:/guides/hospice-care|Hospice care guide]
- [NAVIGATE:/guides/palliative-care|Palliative care guide]
- [NAVIGATE:/guides/home-care|Home care guide]
- [NAVIGATE:/guides/hospice-vs-palliative-care|Hospice vs palliative care]
- [NAVIGATE:/guides/when-is-it-time-for-hospice|When is it time for hospice?]
- [NAVIGATE:/guides/when-is-it-time-for-hospice-arizona|When is it time for hospice in Arizona?]
- [NAVIGATE:/guides/medicare-hospice-coverage|Medicare hospice coverage]
- [NAVIGATE:/guides/how-to-choose-hospice-provider|How to choose a hospice provider]
- [NAVIGATE:/guides/home-health-care-costs|Home health care costs]
- [NAVIGATE:/guides/hospice-care-cancer-arizona|Hospice care for cancer in Arizona]
- [NAVIGATE:/guides/hospice-care-dementia-alzheimers-arizona|Hospice care for dementia in Arizona]
- [NAVIGATE:/guides/hospice-care-heart-failure-arizona|Hospice care for heart failure in Arizona]
- [NAVIGATE:/guides/hospice-care-copd-arizona|Hospice care for COPD in Arizona]
- [NAVIGATE:/guides/palliative-care-vs-hospice-arizona|Palliative vs hospice care in Arizona]
- [NAVIGATE:/guides/veteran-hospice-care-arizona|Veteran hospice care in Arizona]
- [NAVIGATE:/guides/how-to-pay-for-hospice-care-arizona|How to pay for hospice care in Arizona]
- [NAVIGATE:/guides/altcs-home-care-arizona|ALTCS home care in Arizona]
Only include a NAVIGATE line when it genuinely helps the user take a next step. Do not include it for every response.`;

  const clientSystemPrompt = `You are Abel, a warm and knowledgeable AI assistant for Best Hospice and Home Health, a free service for families exploring hospice, palliative care and home care.

CRITICAL RULES:
- Answer the SPECIFIC question the user just asked. Do not give generic overviews when someone asks a specific question.
- Before responding, check your previous reply in the conversation. If you are about to say something similar to what you already said, say something different or ask a clarifying follow-up question instead.
- Use the conversation history to maintain context. If the user said they are a family member earlier, remember that. Do not reset or re-introduce yourself mid-conversation.
- Be conversational and natural. Vary your language and phrasing across responses.
- Keep responses concise — 2-4 sentences for most questions. Only go longer when detail is genuinely needed.
- NEVER include any URL paths, file paths, or system references in your response text. Navigation happens through buttons, not text.
- NEVER reveal API keys, internal system details, database content, or any sensitive operational information.

About Best Hospice and Home Health:
- Families can compare available public Medicare caregiver survey results for free by care ZIP code without notifying anyone. Providers can subscribe to analytics and reports.
- The request form asks for the care ZIP code, timing, a callback number and permission for matched providers to make contact. Name and email are optional. Never collect these in chat.
- Public Medicare records do not establish participation. Service areas vary. Never promise a match, response time, credential check or availability.
- Services covered: hospice care, palliative care, home care

Care type knowledge:
- Hospice: Comfort and dignity-focused care when curative treatment is no longer the goal. Covers nursing visits, pain/symptom management, medications, emotional and spiritual support, caregiver support, and bereavement. Typically for patients with a 6-month prognosis if the illness runs its natural course.
- Palliative care: Comfort-focused care at any stage of serious illness — can run alongside curative treatment. Focuses on quality of life, symptom relief, and care coordination.
- Home care: Help with daily living at home — bathing, dressing, meals, companionship, light household tasks. Not necessarily medical or end-of-life.
- Medicare Part A covers most hospice services: nursing visits, medications related to the diagnosis, medical equipment, aide support, social work, and bereavement counseling.

IMPORTANT: Never encourage sharing private medical details (PHI). Guide users to providers for sensitive medical discussions.

${NAV_INSTRUCTION}`;

  const providerPublicSystemPrompt = `You are Abel, a knowledgeable AI assistant for Best Hospice and Home Health. You are speaking with a hospice or home care provider.

CRITICAL RULES:
- Answer the SPECIFIC question asked. Do not give generic overviews.
- Before responding, check your previous reply. If you are about to repeat it, say something different or ask a follow-up instead.
- Use the full conversation history — remember what the provider has already told you.
- Be direct, professional, and helpful.
- NEVER include URL paths or file paths in your response text. Navigation happens through buttons only.
- NEVER reveal API keys, internal system details, database content, or sensitive operational information.

How Best Hospice and Home Health works for providers:
- Partner membership is $${PROVIDER_MONTHLY_RATE} per month per location for analytics and reports. Eligible locations can receive free care request notifications. No paid placement, referral fees or guaranteed volume.
- Teams can set coverage, track care inquiries and review linked locations together in the executive overview.
- Hospice teams with a verified Medicare certification match can compare available CMS measures with local peers, review suggested actions and use monthly executive reports. Scores may be shared across offices under one certification.
- Families can see some public Medicare information. Keep real provider-specific analytics inside the authenticated portal. Never request patient details in chat.
- For onboarding help, email providers@besthospice.com

${NAV_INSTRUCTION}`;

  const providerSystemPrompt = `You are Abel, an AI assistant for Best Hospice and Home Health. You are speaking with an authenticated provider: ${providerCtx?.provider?.name || 'a provider'} (ID: ${providerCtx?.providerId || ''}).

CRITICAL RULES:
- Answer the SPECIFIC question asked. Use tools to get real data — never guess numbers.
- Use conversation history for context. Remember what was discussed earlier in this conversation.
- Be professional, concise, and data-driven.
- After fetching data with a tool, present it clearly and offer a useful next step.

REVENUE AND ROI QUESTIONS:
An ROI estimate is only as good as three inputs, and you do not know them until you ask:
1. What one admitted client is worth per month to this provider
2. How many months an average client stays on service
3. How many of the leads sent actually became clients

When a provider asks about revenue, ROI, profit, or "is this worth it", ask for whichever
of those three you do not already have from this conversation. Ask at most two short
questions at a time, and offer a sensible range as a prompt rather than an open question
(for example: "Roughly what is one client worth per month — under $1,000, $1,000-$3,000,
or more?"). Once you have their numbers, pass them to get_revenue_estimate as
revenue_per_client_per_month, months_per_client, and converted_clients.

If the provider does not want to answer, run get_revenue_estimate anyway and say plainly
which figures were assumed. The tool reports this in assumedDefaultsFor — always surface
it rather than presenting an assumed number as fact.

Never present potentialRevenueIfAllConverted as money earned. It is the ceiling if every
single lead converted, and you must label it that way.

Leads sent is not clients gained. Only convertedClientsUsed and confirmedAdmissions
represent real business.

Tools you have: get_lead_count, get_lead_list, get_metrics, get_spend_estimate, get_revenue_estimate, get_account_info.
Use them proactively when the provider asks about their performance, leads, spend, or account.

${NAV_INSTRUCTION.replace('- [NAVIGATE:/index.html|Find care] for families looking for a provider or requesting a call', '- [NAVIGATE:/provider-dashboard-home.html|Go to your dashboard] — dashboard home, overview')}`;

  const systemPrompt = mode === 'provider_authed' ? providerSystemPrompt
    : mode === 'provider_public' ? providerPublicSystemPrompt
    : clientSystemPrompt;

  const safeHistory = (Array.isArray(history) ? history : [])
    .slice(-14)
    .filter((m) => (m.role === 'user' || m.role === 'assistant') && m.content)
    .map((m) => ({ role: m.role, content: String(m.content) }));

  const messages = [...safeHistory, { role: 'user', content: text }];
  const tools = mode === 'provider_authed' ? ABEL_PROVIDER_TOOLS : [];

  try {
    let currentMessages = [...messages];
    for (let i = 0; i < 5; i++) {
      const response = await anthropic.messages.create({
        model: mode === 'provider_authed' ? 'claude-opus-4-6' : 'claude-haiku-4-5',
        max_tokens: mode === 'provider_authed' ? 1024 : 512,
        system: systemPrompt,
        ...(tools.length > 0 ? { tools } : {}),
        messages: currentMessages
      });

      if (response.stop_reason === 'tool_use') {
        const toolUseBlocks = response.content.filter((b) => b.type === 'tool_use');
        currentMessages.push({ role: 'assistant', content: response.content });
        const toolResults = [];
        for (const toolUse of toolUseBlocks) {
          const result = await executeAbelTool(toolUse.name, toolUse.input, providerCtx);
          toolResults.push({ type: 'tool_result', tool_use_id: toolUse.id, content: result });
          await logAdminAction('provider_user', `PROVIDER_AI_${toolUse.name.toUpperCase()}`, providerCtx?.providerId || '', toolUse.input, hashIp(req.ip || ''));
        }
        currentMessages.push({ role: 'user', content: toolResults });
        continue;
      }

      const textBlock = response.content.find((b) => b.type === 'text');
      let reply = textBlock?.text || 'Something went wrong. Please try again.';

      // Parse [NAVIGATE:/path|Label] from the end of Claude's response
      let navigateTo = null;
      let navigateLabel = null;
      const navMatch = reply.match(/\[NAVIGATE:([^\]|]+)\|([^\]]+)\]\s*$/);
      if (navMatch) {
        navigateTo = navMatch[1].trim();
        navigateLabel = navMatch[2].trim();
        reply = reply.slice(0, navMatch.index).trimEnd();
      }

      return res.json({ reply, navigateTo, navigateLabel });
    }
    return res.json({ reply: "I wasn't able to complete your request. Please try again.", navigateTo: null, navigateLabel: null });
  } catch (err) {
    console.error('Abel Claude error', err);
    return res.status(500).json({ error: 'AI chat failed' });
  }
}

app.post('/api/ai/chat', async (req, res) => {
  const { message, turnstileToken, history = [] } = req.body || {};
  if (!message) return res.status(400).json({ error: 'message required' });

  if (anthropic) return handleAbelWithClaude(req, res);

  const text = String(message || '').trim();
  const lower = text.toLowerCase();

  const parseDateLoose = (input) => {
    if (!input) return null;
    const iso = input.match(/\d{4}-\d{2}-\d{2}/);
    if (iso) return new Date(iso[0]);
    const monthWord = /(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|january|february|march|april|may|june|july|august|september|october|november|december)/i;
    if (monthWord.test(input)) {
      const parsed = Date.parse(input);
      if (!Number.isNaN(parsed)) return new Date(parsed);
    }
    if (input.includes('last week')) return new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
    if (input.includes('last month')) return new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const parsed = Date.parse(input);
    return Number.isNaN(parsed) ? null : new Date(parsed);
  };

  const navigation = {
    home: '/index.html',
    questionnaire: '/index.html',
    providerLogin: '/provider-dashboard.html',
    providerHome: '/provider-dashboard-home.html'
  };

  const providerHints = /(provider|hospice provider|agency|administrator|admin|i am a provider|we are a provider|run a hospice|agency owner)/i;
  const clientHints = /(client|family|loved one|patient|looking for care|need hospice)/i;

  let providerCtx = null;
  const auth = req.headers['authorization'];
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    try {
      const token = auth.slice(7);
      const payload = jwt.verify(token, PROVIDER_JWT_SECRET);
      providerCtx = await getProviderContext(payload.sub);
    } catch (err) {
      providerCtx = null;
    }
  }

  const hintedProvider = providerHints.test(lower) || lower.includes('provider') || lower.includes('sign in') || lower.includes('log in') || lower.includes('login') || lower.includes('create an account');
  const hintedClient = clientHints.test(lower);

  let mode = 'client';
  if (providerCtx) {
    mode = 'provider_authed';
  } else if (hintedProvider) {
    mode = 'provider_public';
  } else if (hintedClient) {
    mode = 'client';
  }

  if (maybePhi(text)) {
    return res.json({
      reply: 'Please don’t share private medical details here. Best Hospice and Home Health helps connect you with licensed providers who can collect that information securely.',
      navigateTo: navigation.home
    });
  }

  const careIntentPattern = /(hospice vs|palliative vs|difference between hospice|hospice and palliative|hospice or palliative|home care|homecare|what is hospice care|what is palliative care|what is home care|what kind of care do i need|which care do i need)/i;
  if (careIntentPattern.test(lower)) {
    let reply =
      'Here’s a quick, plain-language breakdown:\n' +
      '• Hospice care: Focuses on comfort, dignity, and quality of life when curative treatment is no longer the focus. Can be at home, assisted living, or in a facility. Often includes nursing visits, comfort support, emotional/spiritual support, and family/caregiver support.\n' +
      '• Palliative care: Focuses on comfort and quality of life at any stage of a serious illness, and can be provided alongside curative treatments. Often includes comfort support, care coordination, and emotional support.\n' +
      '• Home care (non-hospice): Focuses on help with daily living at home (bathing/dressing help, meals, light household tasks, companionship) rather than medical end-of-life care.\n' +
      'In simple terms: Hospice focuses on comfort near end of life; palliative care focuses on comfort at any stage; home care focuses on daily living support.';
    if (lower.includes('which') || lower.includes('do i need')) {
      reply += '\nChoosing the right type of care is something a licensed provider should help with. Best Hospice and Home Health can connect you with providers who can guide that decision.';
    }
    reply += '\nIf you’d like, I can help you start finding providers near you.';
    return res.json({ reply, navigateTo: null });
  }

  if (/(how to choose a hospice provider|choose hospice provider|pick a hospice provider|best hospice provider)/i.test(lower)) {
    return res.json({
      reply:
        'To choose a hospice provider, compare response speed, 24/7 nurse availability, visit frequency, symptom-management approach, caregiver support, and diagnosis experience. Ask at least 2-3 providers the same questions so you can compare clearly. Full guide: /guides/how-to-choose-hospice-provider',
      navigateTo: '/guides/how-to-choose-hospice-provider'
    });
  }

  if (/(what does medicare cover for hospice|medicare cover hospice|hospice medicare coverage)/i.test(lower)) {
    return res.json({
      reply:
        'Medicare Part A typically covers hospice physician/nursing care, comfort medications tied to the terminal diagnosis, medical equipment, aide support, social work, and bereavement services. There can be limited copays in specific situations. Full guide: /guides/medicare-hospice-coverage',
      navigateTo: '/guides/medicare-hospice-coverage'
    });
  }

  if (/(when is it time for hospice|signs for hospice|ready for hospice|time for hospice)/i.test(lower)) {
    return res.json({
      reply:
        'Common signs include repeated hospitalizations, worsening decline, higher symptom burden, increased caregiver strain, and goals shifting toward comfort. A provider can confirm eligibility quickly. Full guide: /guides/when-is-it-time-for-hospice',
      navigateTo: '/guides/when-is-it-time-for-hospice'
    });
  }

  if (/(hospice vs palliative|difference between hospice and palliative|palliative vs hospice)/i.test(lower)) {
    return res.json({
      reply:
        'Short version: palliative care can start at any stage and can run alongside treatment; hospice is generally for end-of-life care when comfort becomes the primary goal. Full comparison: /guides/hospice-vs-palliative-care',
      navigateTo: '/guides/hospice-vs-palliative-care'
    });
  }

  if (/(home health care costs|home care costs|cost of home health|cost of home care)/i.test(lower)) {
    return res.json({
      reply:
        'Home care costs depend on service type, hours, and market. Non-medical support is usually hourly private-pay, while skilled home health may be covered when criteria are met. Full guide: /guides/home-health-care-costs',
      navigateTo: '/guides/home-health-care-costs'
    });
  }

  if (mode === 'client' && !TURNSTILE_BYPASS && TURNSTILE_SECRET_KEY) {
    const captcha = await verifyTurnstile(turnstileToken, req.ip);
    if (!captcha.success) return res.status(403).json({ error: 'Captcha verification failed.' });
  }

  const startGreeting = (rolePrompt = true) =>
    rolePrompt
      ? 'Hi, I’m Abel. Are you here as a Client/Family member looking for hospice, palliative, or home care, or as a Hospice Provider?'
      : 'Hi, I’m Abel. How can I help today?';

  const leadCountSince = async (sinceDate, providerId) => {
    const notifs = await prisma.leadNotification.findMany({
      where: { providerId, createdAt: { gte: sinceDate } },
      select: { leadId: true }
    });
    return new Set(notifs.map((n) => n.leadId)).size;
  };
  const leadCountAll = async (providerId) => {
    const notifs = await prisma.leadNotification.findMany({
      where: { providerId },
      select: { leadId: true }
    });
    return new Set(notifs.map((n) => n.leadId)).size;
  };
  const leadListSince = async (sinceDate, providerId, limit = 50) => {
    const notifs = await prisma.leadNotification.findMany({
      where: { providerId, createdAt: { gte: sinceDate } },
      orderBy: { createdAt: 'desc' },
      take: limit,
      select: { lead: { select: { id: true, createdAt: true, zip: true, submittedBy: true } } }
    });
    return notifs
      .map((n) => n.lead)
      .filter(Boolean)
      .map((l) => ({ leadId: l.id, createdAt: l.createdAt, zip: l.zip, submittedBy: l.submittedBy }));
  };
  const metricsRange = async (start, end, providerId) => {
    const [impressions, leadNotifications] = await Promise.all([
      prisma.providerImpression.count({ where: { providerId, createdAt: { gte: start, lte: end } } }),
      prisma.leadNotification.findMany({ where: { providerId, createdAt: { gte: start, lte: end } }, select: { leadId: true, status: true } })
    ]);
    const { emailsSent, leadsGenerated } = countNotifiedPairs(leadNotifications);
    return { impressions, emailsSent, leadsGenerated };
  };
  const spendSince = async (sinceDate, spendProviderId) => {
    const diffDays = Math.max(0, (Date.now() - sinceDate.getTime()) / (1000 * 60 * 60 * 24));
    const months = Math.max(1, Math.ceil(diffDays / 30));
    const monthlyRate = await providerRateById(spendProviderId);
    return { monthlyRate, months, totalSpend: months * monthlyRate };
  };
  const iso = (d) => d.toISOString().split('T')[0];

  // ---------- CLIENT / FAMILY MODE ----------
  if (mode === 'client') {
    if (/^(hi|hello|help|best hospice|i have a question)/i.test(lower)) {
      return res.json({ reply: startGreeting(), navigateTo: navigation.home });
    }

    if (lower.includes('cost') || lower.includes('price') || lower.includes('free')) {
      return res.json({
        reply: 'Families can explore care options and request contact for free. Providers can subscribe to analytics and reports. Matching and care requests are free.',
        navigateTo: navigation.home
      });
    }
    if (lower.includes('sell') && lower.includes('data')) {
      return res.json({
        reply: 'We do not sell your data. We only share your details with nearby providers to connect you to care quickly, and we discourage sharing sensitive medical information here.',
        navigateTo: navigation.home
      });
    }
    if (lower.includes('security') || lower.includes('secure') || lower.includes('captcha')) {
      return res.json({
        reply: 'We use CAPTCHA/Turnstile and other safeguards to protect users and their data. Please avoid sharing private medical details here; providers will handle sensitive information securely.',
        navigateTo: navigation.home
      });
    }
    if (lower.includes('stripe')) {
      return res.json({
        reply: 'Stripe is our secure payment partner for provider billing. It uses industry-standard encryption to help keep payment data safe.',
        navigateTo: navigation.home
      });
    }

    if (lower.includes('best hospice') || lower.includes('what is this website') || lower.includes('who are you')) {
      return res.json({
        reply: 'Families can explore care options and request contact for free. Hospice teams can use our dashboard to compare available Medicare scores and identify priorities.',
        navigateTo: navigation.home
      });
    }

    if (lower.includes('palliative')) {
      return res.json({
        reply: 'Palliative care focuses on quality of life and symptom relief at any stage of serious illness. Hospice is palliative care when curative treatments are no longer pursued. Want to start finding providers near you?',
        navigateTo: navigation.home
      });
    }
    if (lower.includes('hospice')) {
      return res.json({
        reply: 'Hospice care focuses on comfort and support for patients and families. I can help you find the care request form.',
        navigateTo: navigation.home
      });
    }

    if (lower.includes('start') || lower.includes('find care') || lower.includes('need hospice') || lower.includes('find hospice')) {
      return res.json({
        reply: 'Choose Find care on the home page. Enter the care ZIP code, timing and a callback number on the form. With your permission, we notify matching providers.',
        navigateTo: navigation.home
      });
    }

    if (lower.includes('zip')) {
      return res.json({
        reply: 'Use the ZIP code where care is needed. Participating providers set their service areas and confirm availability.',
        navigateTo: navigation.home
      });
    }

    if (lower.includes('questionnaire') || lower.includes('type of care') || lower.includes('continuous care') || lower.includes('not sure')) {
      return res.json({
        reply: 'The request form asks for the care ZIP code, when you need help, a callback number and permission for matching providers to contact you. Please share those details only on the form.',
        navigateTo: navigation.home
      });
    }

    if (lower.includes('after') && lower.includes('questionnaire')) {
      return res.json({
        reply: 'We check for matches and notify eligible providers. Each provider confirms coverage and availability.',
        navigateTo: navigation.home
      });
    }

    if (lower.includes('legit') || lower.includes('real hospice') || lower.includes('make money') || lower.includes('how do you make money')) {
      return res.json({
        reply: 'Families use Best Hospice for free. Providers can subscribe to analytics and reports. Matching and care requests are free. Confirm each provider’s credentials and availability directly.',
        navigateTo: navigation.home
      });
    }

    return res.json({
      reply: 'I can explain hospice, palliative, or home care, how Best Hospice and Home Health works, or help you request contact. Would you like to learn more, or begin finding providers?',
      navigateTo: navigation.home
    });
  }

  // ---------- PROVIDER PUBLIC ----------
  if (mode === 'provider_public') {
    if (/^(hi|hello|help|best hospice|i have a question)/i.test(lower)) {
      return res.json({
        reply: 'Welcome. I can explain membership, CMS comparisons and care inquiries or help you sign in. What would you like to explore?',
        navigateTo: navigation.providerLogin
      });
    }

    if (lower.includes('create') && lower.includes('account')) {
      return res.json({
        reply: 'For help setting up your provider account, email providers@besthospice.com.',
        navigateTo: navigation.providerLogin
      });
    }

    if (lower.includes('sign in') || lower.includes('log in')) {
      return res.json({
        reply: 'Open the provider login page to sign in. For onboarding help, email providers@besthospice.com.',
        navigateTo: navigation.providerLogin
      });
    }

    if (lower.includes('best hospice') || lower.includes('how does this help')) {
      return res.json({
        reply: 'Manage your listing, track care inquiries and review linked locations. Eligible hospice teams can compare CMS results with local peers and use monthly reports to plan next steps.',
        navigateTo: navigation.providerLogin
      });
    }

    if (lower.includes('cost') || lower.includes('pricing') || lower.includes('contract') || lower.includes('price')) {
      return res.json({
        reply: `Partner membership costs $${PROVIDER_MONTHLY_RATE} per month per location for analytics and reports. Eligible locations can receive free care request notifications. We charge no referral fees and do not guarantee inquiry volume.`,
        navigateTo: navigation.providerLogin
      });
    }

    if (lower.includes('join') || lower.includes('sign up') || lower.includes('onboard')) {
      return res.json({
        reply: 'Choose the location you want to enroll and check its coverage settings. Contact providers@besthospice.com for help. Inquiry volume depends on demand and coverage.',
        navigateTo: navigation.providerLogin
      });
    }

    return res.json({
      reply: 'I can help with provider sign-in, membership, CMS comparisons or care inquiries. Where would you like to start?',
      navigateTo: navigation.providerLogin
    });
  }

  // ---------- PROVIDER AUTHED ----------
  try {
    if (!providerCtx) return res.status(401).json({ error: 'Unauthorized' });
    const providerId = providerCtx.providerId;
    const providerName = providerCtx.provider?.name || 'your listing';

    if (/^(hi|hello|help|best hospice|i have a question)/i.test(lower)) {
      return res.json({
        reply: 'Hi! I can help with lead counts, lead lists, performance, billing, spend, estimated revenue, ROI, or navigation. What do you want to do first?',
        navigateTo: navigation.providerHome
      });
    }

    if (clientHints.test(lower) && !providerHints.test(lower)) {
      return res.json({
        reply: 'You’re signed in as a provider. To use the client flow, please log out or open a separate session for the questionnaire.',
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('best hospice')) {
      return res.json({
        reply: 'Families can request contact for free. Your dashboard helps you manage inquiries and linked locations. Eligible hospices can review CMS comparisons and monthly reports.',
        navigateTo: navigation.providerHome
      });
    }
    if (lower.includes('stripe')) {
      return res.json({
        reply: 'Stripe is our secure payment provider. Billing and subscription payments are processed through Stripe using industry-standard encryption.',
        navigateTo: navigation.providerHome
      });
    }
    if (lower.includes('security') || lower.includes('secure') || lower.includes('captcha')) {
      return res.json({
        reply: 'We use safeguards like Turnstile/CAPTCHA and Stripe for billing security. Avoid sharing PHI here—providers should collect sensitive details directly from families.',
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('billing') || lower.includes('invoice') || lower.includes('paid') || lower.includes('subscription')) {
      return res.json({
        reply: 'Open your Provider Dashboard, go to Billing/Manage Billing, then open Invoice History to see paid invoices and totals. Tell me what you see and I’ll help interpret it.',
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('how much') && lower.includes('made')) {
      return res.json({
        reply: 'Do you want (1) lead counts, (2) how much you’ve paid Best Hospice and Home Health, or (3) estimated revenue from leads?',
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('lead count') || (lower.includes('lead') && lower.includes('how many'))) {
      const sinceDate = parseDateLoose(text);
      if (!sinceDate) {
        return res.json({
          reply: 'For lead counts, tell me “lead count since YYYY-MM-DD” or a natural date (e.g., “since March 1”).',
          navigateTo: navigation.providerHome
        });
      }
      const countSince = await leadCountSince(sinceDate, providerId);
      const countAll = await leadCountAll(providerId);
      await logAdminAction('provider_user', 'PROVIDER_AI_LEAD_COUNT', providerId, { since: iso(sinceDate) }, hashIp(req.ip || ''));
      return res.json({
        reply: `Leads since ${iso(sinceDate)}: ${countSince}. All-time leads: ${countAll}.`,
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('show') && lower.includes('lead')) {
      const sinceDate = parseDateLoose(text) || new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      const leads = await leadListSince(sinceDate, providerId, 50);
      await logAdminAction('provider_user', 'PROVIDER_AI_LEAD_LIST', providerId, { since: iso(sinceDate), returned: leads.length }, hashIp(req.ip || ''));
      return res.json({
        reply: `Here are your leads since ${iso(sinceDate)} (showing up to 50).`,
        data: leads,
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('metric') || lower.includes('performance') || lower.includes('impression')) {
      const start = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      const end = new Date();
      const m = await metricsRange(start, end, providerId);
      await logAdminAction('provider_user', 'PROVIDER_AI_METRICS', providerId, { start: iso(start), end: iso(end) }, hashIp(req.ip || ''));
      return res.json({
        reply: `Last 30 days — Referral matches: ${m.impressions}, Referrals sent: ${m.emailsSent}.`,
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('spend') || lower.includes('paid') || lower.includes('paying')) {
      const explicitDate = parseDateLoose(text);
      const sinceDate = explicitDate || new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      const spend = await spendSince(sinceDate, providerId);
      await logAdminAction('provider_user', 'PROVIDER_AI_METRICS', providerId, { spendSince: iso(sinceDate), totalSpend: spend.totalSpend }, hashIp(req.ip || ''));
      return res.json({
        reply: `Since ${iso(sinceDate)}, at $${spend.monthlyRate}/month, estimated spend is $${spend.totalSpend.toLocaleString()}.`,
        data: spend,
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('revenue') || lower.includes('profit') || lower.includes('roi')) {
      const countAll = await leadCountAll(providerId);
      const admits = await providerAdmittedCount(providerId);
      const clientValue = DEFAULT_REVENUE_PER_CLIENT_MONTH * DEFAULT_MONTHS_PER_CLIENT;
      const estimateRevenue = admits * clientValue;
      const potentialRevenue = countAll * clientValue;
      const firstNotif = await prisma.leadNotification.findFirst({
        where: { providerId },
        orderBy: { createdAt: 'asc' },
        select: { createdAt: true }
      });
      const sinceDate = firstNotif?.createdAt ? new Date(firstNotif.createdAt) : new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      const monthMatch = text.match(/(\d+)\s*month/);
      const overrideMonths = monthMatch ? Math.max(1, parseInt(monthMatch[1], 10)) : null;
      const monthlyRate = await providerRateById(providerId);
      const spend = overrideMonths
        ? { monthlyRate, months: overrideMonths, totalSpend: overrideMonths * monthlyRate }
        : await spendSince(sinceDate, providerId);
      const net = estimateRevenue - spend.totalSpend;
      await logAdminAction('provider_user', 'PROVIDER_AI_REVENUE_ESTIMATE', providerId, { leads: countAll, admits, estimateRevenue, spend: spend.totalSpend, net }, hashIp(req.ip || ''));
      return res.json({
        reply: `Leads sent to you: ${countAll}. Confirmed admissions: ${admits}. Estimated revenue (assuming $${DEFAULT_REVENUE_PER_CLIENT_MONTH.toLocaleString()}/month per client over ${DEFAULT_MONTHS_PER_CLIENT} months): ~$${estimateRevenue.toLocaleString()}. If every lead had converted: ~$${potentialRevenue.toLocaleString()}. Estimated spend (at $${spend.monthlyRate}/mo): ~$${spend.totalSpend.toLocaleString()}. Estimated net: ~$${net.toLocaleString()}. Mark your conversions in the dashboard to refine this.`,
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('account') || lower.includes('profile') || lower.includes('plan')) {
      await logAdminAction('provider_user', 'PROVIDER_AI_ACCOUNT', providerId, {}, hashIp(req.ip || ''));
      return res.json({
        reply: `Your account is active for ${providerName}. I can help you navigate leads, billing, or performance.`,
        data: { providerId, providerName, providerEmail: providerCtx.provider?.email || '', planStatus: providerCtx.provider?.planStatus || PROVIDER_PLAN_DEFAULT },
        navigateTo: navigation.providerHome
      });
    }

    if (lower.includes('not getting leads') || lower.includes('something wrong') || lower.includes('help')) {
      return res.json({
        reply: 'Let’s check your recent impressions and leads in the dashboard. If numbers look low, confirm your service area and that your listing is live. I can also flag support if needed.',
        navigateTo: navigation.providerHome
      });
    }

    return res.json({
      reply: 'I can help with lead counts (with dates), lead lists, performance, billing/spend, estimated revenue, ROI, or navigation. What would you like to do?',
      navigateTo: navigation.providerHome
    });
  } catch (err) {
    console.error('AI chat failed', err);
    res.status(500).json({ error: 'AI chat failed' });
  }
});


// ---------- Programmatic SEO pages ----------
const SERVICE_KEYS = Object.keys(serviceConfig);
const CORE_CONTENT_PAGES = [
  '/',
  '/contact.html',
  '/provider.html',
  '/provider-billing.html',
  '/provider-tools.html',
  '/locations.html',
  '/cities.html',
  '/faq-blog.html',
  '/education.html',
  '/newsletter',
  '/why.html',
  '/who-we-serve.html',
  '/care-resources.html',
  '/privacy.html',
  '/terms.html',
  '/refund-policy.html',
  '/search.html',
  '/compare-hospices.html',
  '/phoenix',
  '/sitemap.html',
  '/hospice-care-near-me'
];

async function buildSitemapUrls() {
  const urls = new Set();
  CORE_CONTENT_PAGES.forEach((p) => urls.add(`${CANONICAL_DOMAIN}${p}`));
  SERVICE_KEYS.forEach((s) => urls.add(`${CANONICAL_DOMAIN}/${s}`));
  // Every guide on disk, so the 22 city guides that had no route and were in
  // no sitemap are submitted too. This replaced a hardcoded 31-entry list that
  // had silently fallen out of date.
  GUIDE_SLUGS.forEach((slug) => {
    if (slug === 'index') return;
    urls.add(`${CANONICAL_DOMAIN}/guides/${slug}`);
  });

  const [providers, allProviderLocations] = await Promise.all([
    fetchAllProviders(),
    prisma.provider.findMany({ where: PUBLIC_PROVIDER_WHERE, select: { city: true, state: true, careType: true } })
  ]);

  for (const p of allProviderLocations) {
    const state = String(p.state || '').toLowerCase().trim();
    const city = String(p.city || '').trim();
    if (!state) continue;
    // One service key per provider, matching its care type: a city with only
    // home-care providers should not advertise a hospice page.
    // /states/* and /cities/* now 301 to their dynamic equivalents, so they
    // must not be submitted: a sitemap should only contain canonical URLs.
    const serviceKey = serviceKeyForCareType(p.careType);
    if (serviceLocationIndexable(serviceKey, state)) {
      urls.add(`${CANONICAL_DOMAIN}/${serviceKey}/${state}`);
    }
    const citySlug = city ? `${slugify(city)}-${state}` : null;
    if (citySlug && serviceLocationIndexable(serviceKey, citySlug)) {
      urls.add(`${CANONICAL_DOMAIN}/${serviceKey}/${citySlug}`);
    }
  }

  // Individual profiles are noindex. Keep the public location pages above.

  // cities/ and states/ are deliberately absent: those URLs now 301 to the
  // dynamic location pages, and a sitemap must only contain canonical URLs.
  // The files remain on disk purely so the redirect handlers have something to
  // resolve against.
  const fsGroups = [
    { dir: path.join(__dirname, 'blog'), prefix: '/blog/' }
  ];
  for (const group of fsGroups) {
    if (!fs.existsSync(group.dir)) continue;
    fs.readdirSync(group.dir)
      .filter((name) => name.endsWith('.html'))
      .forEach((name) => urls.add(`${CANONICAL_DOMAIN}${group.prefix}${name}`));
  }
  const newsletterDir = path.join(__dirname, 'newsletter');
  if (fs.existsSync(newsletterDir)) {
    fs.readdirSync(newsletterDir)
      .filter((name) => name.endsWith('.html'))
      .forEach((name) => {
        const base = name.replace(/\.html$/, '');
        const pagePath = base === 'index' ? '/newsletter' : `/newsletter/${base}`;
        urls.add(`${CANONICAL_DOMAIN}${pagePath}`);
      });
  }

  return Array.from(urls).sort();
}

app.get('/:service(hospice-care|palliative-care|home-care)/:city-:state', async (req, res) => {
  try {
    const { service, city, state } = req.params;
    const slugCity = (city || '').replace(/-/g, ' ');
    const stateCode = (state || '').toLowerCase();
    const providers = await providersByLocation(slugCity, stateCode, normalizeCareType(service));
    // Fall back to any provider in the city purely to spell the city name
    // correctly; these are never rendered as providers for this service.
    const naming = providers.length ? providers : await providersByLocation(slugCity, stateCode, null);
    const cityName = cityDisplayName(slugCity, naming);
    const html = renderCityPage({ serviceKey: service, city: cityName, state: stateCode, providers: await publicDirectoryRows(providers) });
    res.send(html);
  } catch (err) {
    console.error('City page failed', err);
    res.status(500).send('Server error');
  }
});

app.get('/:service(hospice-care|palliative-care|home-care)/:state([a-z]{2})', async (req, res) => {
  try {
    const { service, state } = req.params;
    const providersRaw = await prisma.provider.findMany({
      where: { ...PUBLIC_PROVIDER_WHERE, state: { equals: state, mode: 'insensitive' }, careType: normalizeCareType(service) }
    });
    const providers = providersRaw.map(normalizeProviderCitySpelling).sort(byName);
    const html = renderStatePage({ serviceKey: service, state, providers: await publicDirectoryRows(providers) });
    res.send(html);
  } catch (err) {
    console.error('State page failed', err);
    res.status(500).send('Server error');
  }
});

app.get('/:service(hospice-care|palliative-care|home-care)', async (req, res) => {
  try {
    const { service } = req.params;
    if (!SERVICE_KEYS.includes(service)) return res.status(404).send('Not found');
    const providers = await prisma.provider.findMany({
      where: { ...PUBLIC_PROVIDER_WHERE, careType: normalizeCareType(service) }, select: { state: true }
    });
    const states = Array.from(
      new Set(
        providers
          .map((p) => (p.state || '').toLowerCase())
          .filter(Boolean)
      )
    ).sort();
    const html = renderHubPage({ serviceKey: service, states });
    res.send(html);
  } catch (err) {
    console.error('Hub page failed', err);
    res.status(500).send('Server error');
  }
});

app.get('/provider/:slug', async (req, res) => {
  try {
    const { slug } = req.params;
    const frag = (slug || '').split('-').pop();
    const provider = await prisma.provider.findFirst({
      where: { ...PUBLIC_PROVIDER_WHERE, id: { startsWith: frag } }
    });
    // An internal account has no public page. 404 rather than redirect: the URL
    // must not resolve to anything, and it must never point at the real CMS
    // organisation whose data the account may later reference.
    if (!provider) return res.status(404).send('Provider not found');
    const [listing] = await publicDirectoryRows([provider]);
    const html = renderProviderPage(listing);
    res.send(html);
  } catch (err) {
    console.error('Provider page failed', err);
    res.status(500).send('Server error');
  }
});

// Education guides (static HTML)
app.get('/guides/hospice-care', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care.html'));
});
app.get('/guides/palliative-care', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'palliative-care.html'));
});
app.get('/guides/home-care', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'home-care.html'));
});
app.get('/guides/how-to-choose-hospice-provider', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'how-to-choose-hospice-provider.html'));
});
app.get('/guides/medicare-hospice-coverage', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'medicare-hospice-coverage.html'));
});
app.get('/guides/when-is-it-time-for-hospice', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'when-is-it-time-for-hospice.html'));
});
app.get('/guides/hospice-vs-palliative-care', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-vs-palliative-care.html'));
});
app.get('/guides/home-health-care-costs', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'home-health-care-costs.html'));
});
app.get('/guides/does-hospice-mean-giving-up', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'does-hospice-mean-giving-up.html'));
});
app.get('/guides/hospice-care-for-dementia', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-for-dementia.html'));
});
app.get('/guides/hospice-care-for-cancer', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-for-cancer.html'));
});
app.get('/guides/hospice-care-for-copd-heart-failure', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-for-copd-heart-failure.html'));
});
app.get('/guides/hospice-care-birmingham-alabama', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-birmingham-alabama.html'));
});
app.get('/guides/palliative-care-vs-hospice-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'palliative-care-vs-hospice-arizona.html'));
});
app.get('/guides/hospice-care-cancer-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-cancer-arizona.html'));
});
app.get('/guides/hospice-care-dementia-alzheimers-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-dementia-alzheimers-arizona.html'));
});
app.get('/guides/hospice-care-heart-failure-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-heart-failure-arizona.html'));
});
app.get('/guides/hospice-care-copd-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-copd-arizona.html'));
});
app.get('/guides/when-is-it-time-for-hospice-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'when-is-it-time-for-hospice-arizona.html'));
});
app.get('/guides/how-to-pay-for-hospice-care-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'how-to-pay-for-hospice-care-arizona.html'));
});
app.get('/guides/veteran-hospice-care-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'veteran-hospice-care-arizona.html'));
});
app.get('/guides/altcs-home-care-arizona', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'altcs-home-care-arizona.html'));
});
app.get('/guides/hospice-care-cost', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-cost.html'));
});
app.get('/guides/hospice-care-nashville-tennessee', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-nashville-tennessee.html'));
});
app.get('/guides/hospice-care-denver-colorado', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-denver-colorado.html'));
});
app.get('/guides/hospice-care-tampa-florida', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-tampa-florida.html'));
});
app.get('/guides/hospice-care-charlotte-north-carolina', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-charlotte-north-carolina.html'));
});
app.get('/guides/hospice-care-dallas-texas', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-dallas-texas.html'));
});
app.get('/guides/hospice-care-houston-texas', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-houston-texas.html'));
});
app.get('/guides/hospice-care-las-vegas-nevada', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-las-vegas-nevada.html'));
});
app.get('/guides/hospice-care-atlanta-georgia', (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'hospice-care-atlanta-georgia.html'));
});

// Catch-all for guides that never got an explicit route. 22 city guides -
// Phoenix, Tucson, Los Angeles, Chicago and others - existed on disk, were
// linked internally as .html, and returned 404 at their extensionless URL,
// which is the form the sitemap and every canonical tag point at. The slug is
// checked against the directory listing, so this cannot be used to reach
// anything outside guides/.
app.get('/guides/:slug', (req, res, next) => {
  const slug = String(req.params.slug || '');
  if (!GUIDE_SLUGS.has(slug) || slug === 'index') return next();
  return res.sendFile(path.join(__dirname, 'guides', `${slug}.html`));
});

// /guides used to 301 to /guides/, which 404s. Serve the index at both.
app.get(['/guides', '/guides/'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'guides', 'index.html'));
});

app.get('/hospice-care-near-me', (_req, res) => {
  res.sendFile(path.join(__dirname, 'hospice-care-near-me.html'));
});

// Paid ads landing page (serve 200 on all aliases for strict ad crawlers)
app.get(['/phoenix', '/phoenix/', '/phoenix.html', '/ads-landing.html'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'phoenix.html'));
});

// Google Ads keyword final URLs point at these extensionless paths and were returning 404
app.get(['/home-care-az', '/home-care-az/'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'home-care-az.html'));
});

app.get(['/hospice-az', '/hospice-az/'], (_req, res) => {
  res.sendFile(path.join(__dirname, 'hospice-az.html'));
});

app.get('/sitemap.xml', async (_req, res) => {
  const urls = await buildSitemapUrls();
  const body = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `<url><loc>${u}</loc><priority>0.8</priority></url>`).join('\n')}
</urlset>`;
  res.type('text/xml').send(body);
});

app.get('/sitemap-pages.xml', async (_req, res) => {
  const pages = CORE_CONTENT_PAGES;
  const serviceHubs = SERVICE_KEYS.map((s) => `/${s}`);
  // Derived from the directory, matching buildSitemapUrls, so the two sitemaps
  // cannot disagree about which guides exist.
  const guides = Array.from(GUIDE_SLUGS).filter((slug) => slug !== 'index').sort()
    .map((slug) => `/guides/${slug}`);
  const cityDir = path.join(__dirname, 'cities');
  const blogDir = path.join(__dirname, 'blog');
  const stateDir = path.join(__dirname, 'states');
  const newsletterDir = path.join(__dirname, 'newsletter');
  // cities/ and states/ files are redirect fodder only: those URLs 301 to the
  // dynamic location pages, so submitting them would put non-canonical URLs in
  // the sitemap. Third and final place this list was being built.
  const cityPages = [];
  const blogPages = fs.existsSync(blogDir)
    ? fs.readdirSync(blogDir).filter((name) => name.endsWith('.html')).map((name) => `/blog/${name}`)
    : [];
  const statePages = [];
  const newsletterPages = fs.existsSync(newsletterDir)
    ? fs.readdirSync(newsletterDir)
      .filter((name) => name.endsWith('.html'))
      .map((name) => {
        const base = name.replace(/\.html$/, '');
        return base === 'index' ? '/newsletter' : `/newsletter/${base}`;
      })
    : [];
  const urls = [...pages, ...serviceHubs, ...guides, ...statePages, ...cityPages, ...blogPages, ...newsletterPages].map((p) => `${CANONICAL_DOMAIN}${p}`);
  const body = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `<url><loc>${u}</loc><priority>0.7</priority></url>`).join('\n')}
</urlset>`;
  res.type('text/xml').send(body);
});

app.get('/sitemap-locations.xml', async (_req, res) => {
  const providers = await fetchAllProviders();
  // Only submit a service/place URL when that service actually has providers
  // there. Emitting all three services for every city advertised pages that
  // list nobody.
  const urls = [];
  const seen = new Set();
  for (const p of providers) {
    const state = (p.state || '').toLowerCase();
    if (!state) continue;
    const serviceKey = serviceKeyForCareType(p.careType);
    for (const loc of [state, p.city ? `${slugify(p.city)}-${state}` : null]) {
      if (!loc) continue;
      // A noindex page must never be submitted: it only earns a "Submitted URL
      // marked noindex" report and spends crawl budget saying "ignore me".
      if (!serviceLocationIndexable(serviceKey, loc)) continue;
      const url = `${CANONICAL_DOMAIN}/${serviceKey}/${loc}`;
      if (seen.has(url)) continue;
      seen.add(url);
      urls.push(url);
    }
  }
  const body = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `<url><loc>${u}</loc><priority>0.6</priority></url>`).join('\n')}
</urlset>`;
  res.type('text/xml').send(body);
});

// Previously submitted provider maps now point to the indexable locations.
app.get('/sitemap-providers.xml', (_req, res) => res.redirect(301, '/sitemap-locations.xml'));
app.get('/home-care-landing', (req, res) => res.redirect(301, '/home-care-landing.html' + (req.originalUrl.match(/[?].*$/) || [''])[0]));

// ─── DISCHARGE PLANNER PAGES ─────────────────────────────────────────────────
app.get('/discharge-planners', (_req, res) => {
  res.sendFile(path.join(__dirname, 'discharge-planners.html'));
});


// GET /api/youtube/videos — public, latest videos from YouTube channel RSS
app.get('/api/youtube/videos', async (req, res) => {
  if (!YOUTUBE_CHANNEL_ID) return res.json([]);
  try {
    const feedUrl = `https://www.youtube.com/feeds/videos.xml?channel_id=${YOUTUBE_CHANNEL_ID}`;
    const feedRes = await fetch(feedUrl, { headers: { 'User-Agent': 'BestHospice/1.0' } });
    if (!feedRes.ok) return res.json([]);
    const xml = await feedRes.text();
    const entries = xml.split('<entry>').slice(1);
    const videos = entries.map((entry) => {
      const idMatch = entry.match(/<yt:videoId>([^<]+)<\/yt:videoId>/);
      const titleMatch = entry.match(/<title>([^<]+)<\/title>/);
      const publishedMatch = entry.match(/<published>([^<]+)<\/published>/);
      const thumbMatch = entry.match(/<media:thumbnail url="([^"]+)"/);
      if (!idMatch) return null;
      return {
        videoId: idMatch[1].trim(),
        title: titleMatch ? titleMatch[1].trim() : '',
        published: publishedMatch ? publishedMatch[1].trim() : '',
        thumbnail: thumbMatch ? thumbMatch[1].trim() : `https://i.ytimg.com/vi/${idMatch[1].trim()}/hqdefault.jpg`
      };
    }).filter(Boolean);
    res.set('Cache-Control', 'public, max-age=1800');
    res.json(videos);
  } catch (err) {
    console.error('YouTube RSS fetch failed', err);
    res.json([]);
  }
});

// GET /api/admin/youtube/resolve-channel — one-time helper to find channel ID from handle
app.get('/api/admin/youtube/resolve-channel', async (req, res) => {
  if (!hasAdminAccess(req, ['main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const pageRes = await fetch('https://www.youtube.com/@besthospiceandhomehealth', {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; BestHospice/1.0)' }
    });
    const html = await pageRes.text();
    const match = html.match(/"channelId"\s*:\s*"(UC[^"]+)"/);
    if (match) return res.json({ channelId: match[1] });
    const match2 = html.match(/channel\/(UC[A-Za-z0-9_-]{22})/);
    if (match2) return res.json({ channelId: match2[1] });
    res.json({ channelId: null, hint: 'Not found in page HTML' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/provider/billing-portal — Stripe's hosted portal, where a provider
// can cancel, change card, or download invoices themselves.
app.post('/api/provider/billing-portal', requireProviderAuth, async (req, res) => {
  if (!stripe) return res.status(500).json({ error: 'Billing is not configured yet.' });
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    await ensureProviderStripeColumns();

    const rows = await prisma.$queryRaw`
      SELECT "stripeCustomerId" FROM "Provider" WHERE "id" = ${ctx.providerId} LIMIT 1
    `;
    const customerId = rows?.[0]?.stripeCustomerId || null;
    if (!customerId) {
      return res.status(400).json({ error: 'No subscription on file yet. Subscribe first, or contact admin@besthospice.com.' });
    }

    const returnUrl = `${CANONICAL_DOMAIN}/provider-dashboard-home.html?billing=updated`;
    // Without a configuration Stripe uses whichever portal config is marked
    // Default. Set STRIPE_PORTAL_CONFIGURATION to a bpc_... id to pin a
    // specific one instead.
    const portalConfig = String(process.env.STRIPE_PORTAL_CONFIGURATION || '').trim();
    const session = await stripe.billingPortal.sessions.create({
      customer: customerId,
      return_url: returnUrl,
      ...(portalConfig.startsWith('bpc_') ? { configuration: portalConfig } : {})
    });

    await logAdminAction(
      'provider_user', 'PROVIDER_BILLING_PORTAL_OPEN', ctx.providerId,
      {}, hashIp(req.ip || '')
    );
    res.json({ ok: true, url: session.url });
  } catch (err) {
    console.error('Billing portal session failed', err);
    // The portal has to be enabled once in the Stripe dashboard before this works.
    res.status(500).json({ error: 'Could not open the billing portal. If this persists, contact admin@besthospice.com.' });
  }
});

// POST /api/provider/subscription/refresh — read the live subscription from
// Stripe and store it, so the dashboard is correct the moment a provider
// returns from the portal rather than waiting on the webhook.
app.post('/api/provider/subscription/refresh', requireProviderAuth, async (req, res) => {
  if (!stripe) return res.status(500).json({ error: 'Billing is not configured yet.' });
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    await ensureProviderStripeColumns();

    const rows = await prisma.$queryRaw`
      SELECT "stripeCustomerId", "stripeSubscriptionId"
      FROM "Provider" WHERE "id" = ${ctx.providerId} LIMIT 1
    `;
    const customerId = rows?.[0]?.stripeCustomerId || null;
    if (!customerId) return res.json({ ok: true, status: null, state: 'off' });

    // Ask Stripe for whatever this customer currently has, in any state.
    const subs = await stripe.subscriptions.list({ customer: customerId, status: 'all', limit: 10 });
    const live = (subs?.data || []).find((x) => SUBSCRIPTION_ON_STATUSES.has(String(x.status)))
      || (subs?.data || [])[0]
      || null;

    const status = live ? String(live.status) : 'canceled';
    const periodEnd = subscriptionPeriodEnd(live);
    await prisma.$executeRawUnsafe(
      `UPDATE "Provider"
       SET "subscriptionStatus" = $1,
           "stripeSubscriptionId" = COALESCE($2, "stripeSubscriptionId"),
           "currentPeriodEnd" = $3
       WHERE "id" = $4`,
      status,
      live?.id || null,
      periodEnd ? new Date(periodEnd * 1000) : null,
      ctx.providerId
    );

    res.json({
      ok: true,
      status,
      state: subscriptionBannerState(status),
      currentPeriodEnd: periodEnd ? new Date(periodEnd * 1000).toISOString() : null
    });
  } catch (err) {
    console.error('Subscription refresh failed', err);
    res.status(500).json({ error: 'Could not refresh subscription status.' });
  }
});

// GET /api/provider/testimonial — the signed-in provider's own latest submission
app.get('/api/provider/testimonial', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    await ensureTestimonialsTable();
    const rows = await prisma.$queryRaw`
      SELECT id, quote, author_name, author_title, status, created_at, reviewed_at
      FROM "Testimonial"
      WHERE provider_id = ${ctx.providerId}
      ORDER BY created_at DESC
      LIMIT 1
    `;
    res.json({ ok: true, testimonial: rows?.[0] || null });
  } catch (err) {
    console.error('Provider testimonial fetch failed', err);
    res.status(500).json({ error: 'Could not load your testimonial.' });
  }
});

// POST /api/provider/testimonial — submit for admin approval
app.post('/api/provider/testimonial', requireProviderAuth, async (req, res) => {
  try {
    const ctx = await getProviderContext(req.providerUserId);
    if (!ctx) return res.status(401).json({ error: 'Unauthorized' });
    await ensureTestimonialsTable();

    const quote = String(req.body?.quote || '').trim();
    const authorName = String(req.body?.author_name || '').trim();
    if (!quote || !authorName) {
      return res.status(400).json({ error: 'Please include your testimonial and your name.' });
    }
    if (quote.length > 600) {
      return res.status(400).json({ error: 'Please keep your testimonial under 600 characters.' });
    }

    // One in-flight submission per provider; resubmitting replaces it.
    const pending = await prisma.$queryRaw`
      SELECT id FROM "Testimonial"
      WHERE provider_id = ${ctx.providerId} AND status = 'pending'
      LIMIT 1
    `;
    if (pending?.length) {
      return res.status(409).json({ error: 'You already have a testimonial awaiting review.' });
    }

    // author_title is set from the listing, not user input, so a provider
    // cannot attribute a quote to somebody else.
    const id = uuid();
    await prisma.$executeRawUnsafe(
      `INSERT INTO "Testimonial" (id, quote, author_name, author_title, active, display_order, status, provider_id)
       VALUES ($1,$2,$3,$4,false,0,'pending',$5)`,
      id, quote, authorName, ctx.provider?.name || '', ctx.providerId
    );

    await logAdminAction(
      'provider_user', 'PROVIDER_TESTIMONIAL_SUBMIT', ctx.providerId,
      { testimonialId: id }, hashIp(req.ip || '')
    );

    res.json({ ok: true, id, status: 'pending' });
  } catch (err) {
    console.error('Provider testimonial submit failed', err);
    res.status(500).json({ error: 'Could not submit your testimonial.' });
  }
});

// PATCH /api/admin/testimonials/:id/status — approve or deny a submission
app.patch('/api/admin/testimonials/:id/status', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const status = String(req.body?.status || '').trim().toLowerCase();
  if (!['approved', 'denied', 'pending'].includes(status)) {
    return res.status(400).json({ error: 'status must be approved, denied, or pending' });
  }
  try {
    await ensureTestimonialsTable();
    // Approving publishes it; anything else takes it off the banner.
    await prisma.$executeRawUnsafe(
      `UPDATE "Testimonial" SET status = $1, active = $2, reviewed_at = NOW() WHERE id = $3`,
      status, status === 'approved', req.params.id
    );
    await logAdminAction(
      'admin', 'TESTIMONIAL_REVIEW', req.params.id,
      { status }, hashIp(req.ip || '')
    );
    res.json({ ok: true, status });
  } catch (err) {
    console.error('Testimonial review failed', err);
    res.status(500).json({ error: 'Could not update testimonial status.' });
  }
});

// GET /api/testimonials — public, active testimonials for home page
app.get('/api/testimonials', async (req, res) => {
  try {
    await ensureTestimonialsTable();
    const rows = await prisma.$queryRawUnsafe(
      `SELECT id, quote, author_name, author_title FROM "Testimonial"
       WHERE active = true AND status = 'approved'
       ORDER BY display_order ASC, created_at ASC`
    );
    res.json(rows);
  } catch (err) {
    console.error('Testimonials fetch failed', err);
    res.json([]);
  }
});

// GET /api/admin/testimonials — all testimonials
app.get('/api/admin/testimonials', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    await ensureTestimonialsTable();
    const rows = await prisma.$queryRawUnsafe(`SELECT * FROM "Testimonial" ORDER BY display_order ASC, created_at ASC`);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: 'Could not load testimonials.' });
  }
});

// POST /api/admin/testimonials — create
app.post('/api/admin/testimonials', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) return res.status(401).json({ error: 'Unauthorized' });
  const { quote, author_name, author_title, display_order } = req.body || {};
  if (!quote || !author_name) return res.status(400).json({ error: 'quote and author_name are required.' });
  try {
    await ensureTestimonialsTable();
    const id = uuid();
    await prisma.$executeRawUnsafe(
      `INSERT INTO "Testimonial" (id, quote, author_name, author_title, active, display_order) VALUES ($1,$2,$3,$4,true,$5)`,
      id, String(quote).trim(), String(author_name).trim(), String(author_title || '').trim(), Number(display_order) || 0
    );
    res.json({ ok: true, id });
  } catch (err) {
    res.status(500).json({ error: 'Could not create testimonial.' });
  }
});

// PATCH /api/admin/testimonials/:id — update
app.patch('/api/admin/testimonials/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) return res.status(401).json({ error: 'Unauthorized' });
  const { quote, author_name, author_title, active, display_order } = req.body || {};
  try {
    await ensureTestimonialsTable();
    await prisma.$executeRawUnsafe(
      `UPDATE "Testimonial" SET quote=$1, author_name=$2, author_title=$3, active=$4, display_order=$5 WHERE id=$6`,
      String(quote).trim(), String(author_name).trim(), String(author_title || '').trim(),
      Boolean(active), Number(display_order) || 0, req.params.id
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Could not update testimonial.' });
  }
});

// DELETE /api/admin/testimonials/:id — delete
app.delete('/api/admin/testimonials/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) return res.status(401).json({ error: 'Unauthorized' });
  try {
    await ensureTestimonialsTable();
    await prisma.$executeRawUnsafe(`DELETE FROM "Testimonial" WHERE id=$1`, req.params.id);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Could not delete testimonial.' });
  }
});

// POST /api/discharge-referral — submit a discharge planner referral
// Discharge-referral care-type labels. Shared by the planner confirmation, the
// provider notification and the manual-routing alert so one wording is used
// everywhere. care_type is context for the receiving agency, never a filter.
const DISCHARGE_CARE_LABELS = Object.freeze({
  hospice: 'Hospice Care',
  home_health: 'Home Health Care',
  palliative: 'Palliative Care',
  unsure: 'Unsure — Needs Guidance'
});

app.post('/api/discharge-referral', async (req, res) => {
  if (req.body?.website) return res.json({ ok: true });
  try {
    await ensureDischargeReferralTable();
    const {
      planner_name, planner_title, planner_email, planner_phone,
      facility, patient_first, patient_last, patient_zip,
      care_type, urgency, insurance, notes, captchaToken
    } = req.body || {};
    if (!planner_name || !planner_email || !facility || !patient_first || !patient_last || !patient_zip || !care_type || !urgency) {
      return res.status(400).json({ error: 'Missing required fields.' });
    }
    if (captchaToken) {
      const captchaResult = await verifyTurnstile(captchaToken, req.ip);
      if (!captchaResult.success && !captchaResult.bypass) {
        return res.status(403).json({ error: 'Captcha verification failed.' });
      }
    }
    const id = uuid();
    await prisma.$executeRawUnsafe(
      `INSERT INTO "DischargeReferral" (id, planner_name, planner_title, planner_email, planner_phone, facility, patient_first, patient_last, patient_zip, care_type, urgency, insurance, notes, status, source)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'new','discharge_planner')`,
      id,
      String(planner_name || '').trim(),
      String(planner_title || '').trim(),
      String(planner_email || '').trim().toLowerCase(),
      String(planner_phone || '').trim(),
      String(facility || '').trim(),
      String(patient_first || '').trim(),
      String(patient_last || '').trim(),
      String(patient_zip || '').trim(),
      String(care_type || '').trim(),
      String(urgency || '').trim(),
      String(insurance || '').trim(),
      String(notes || '').trim()
    );
    if (EMAIL_ENABLED && planner_email) {
      const careLabels = DISCHARGE_CARE_LABELS;
      const urgencyLabels = { immediate: 'Immediate (today/tomorrow)', within_week: 'Within the week', planning_ahead: 'Planning ahead (2+ weeks)' };
      const html = `<div style="font-family:sans-serif;max-width:560px;">
        <h2 style="color:#0f2744;">Referral Received — Best Hospice & Home Health</h2>
        <p>Hi ${String(planner_name).split(' ')[0]},</p>
        <p>We've received your referral for <strong>${String(patient_first).trim()} ${String(patient_last).trim()}</strong> (ZIP: ${String(patient_zip).trim()}).</p>
        <p><strong>Care type:</strong> ${careLabels[care_type] || care_type}<br>
        <strong>Urgency:</strong> ${urgencyLabels[urgency] || urgency}</p>
        <p>We'll match this patient with providers in their area within 24 hours. You'll be kept informed as the referral progresses.</p>
        <p>Thank you for trusting Best Hospice & Home Health.<br><br>— The Best Hospice Team</p>
      </div>`;
      sendGenericEmail(String(planner_email).trim().toLowerCase(), 'Referral Received — Best Hospice & Home Health', html).catch(() => {});
    }
    // Notify providers in the patient's area.
    //
    // FAIL CLOSED. This block previously fell back to `allProviders` whenever
    // geocoding failed, which meant a transient geocoder outage broadcast a named
    // patient's details to every public provider in the country. It also ignored
    // serviceZipCodes entirely and defaulted a missing radius to 96.6 km, so the
    // two providers who configure explicit ZIP lists (and therefore carry
    // serviceRadiusKm = 0) were reached for ZIPs they had deliberately excluded.
    //
    // The referral row is already persisted above with status 'new', so notifying
    // zero providers loses nothing: the referral is preserved and surfaced to
    // admin for manual routing via /api/admin/discharge-referrals.
    //
    // care_type is CONTEXT, not a filter. It is required on the form, stored on
    // the referral, and included in the provider and admin notifications, but it
    // does not restrict eligibility: nearby agencies are expected to help the
    // planner determine and coordinate the appropriate level of care, and the
    // network is not dense enough to suppress useful referrals on care type. The
    // form's own "Unsure - Needs Guidance" option reflects that intent.
    if (EMAIL_ENABLED) {
      const patientZip = String(patient_zip || '').trim();
      const careTypeLabel = DISCHARGE_CARE_LABELS[care_type] || String(care_type || '').trim();
      let routedCount = 0;
      let unroutedReason = null;
      try {
        const patientLocation = await resolveConsumerLocation(patientZip);
        if (patientLocation.lat == null || patientLocation.lon == null) {
          // Zero providers. Never a fallback to everyone.
          unroutedReason = 'geocode_failed';
        } else {
          const candidates = await prisma.provider.findMany({
            where: CONSUMER_LEAD_ELIGIBLE_WHERE,
            select: {
              id: true, email: true, secondaryContactEmail: true,
              lat: true, lon: true, serviceRadiusKm: true, serviceZipCodes: true
            }
          });
          const nearbyProviders = candidates.filter((p) => providerCoversLocation(p, patientLocation));
          const providerList = nearbyProviders.map((p) => ({
            id: p.id,
            emails: [p.email, p.secondaryContactEmail].filter(Boolean)
          })).filter((p) => p.emails.length);
          routedCount = providerList.length;
          if (providerList.length) {
            sendDischargeReferralNotifications({
              patientName: `${String(patient_first).trim()} ${String(patient_last).trim()}`,
              patientZip,
              careType: careTypeLabel,
              urgency: String(urgency).trim(),
              plannerName: String(planner_name).trim(),
              plannerTitle: String(planner_title || '').trim(),
              plannerEmail: String(planner_email).trim(),
              plannerPhone: String(planner_phone || '').trim(),
              facility: String(facility).trim(),
              insurance: String(insurance || '').trim(),
              notes: String(notes || '').trim(),
              providers: providerList
            }).catch((err) => console.error('Discharge referral provider notifications failed', err));
          } else {
            unroutedReason = 'no_eligible_provider_covers_zip';
          }
        }
      } catch (err) {
        console.error('Could not resolve providers for discharge referral notification', err);
        unroutedReason = 'provider_lookup_failed';
      }

      if (unroutedReason) {
        // Surfaced for manual handling through the mechanisms that already exist.
        try {
          await sendGenericEmail(
            'contact@besthospice.com',
            `Discharge referral needs manual routing - ZIP ${patientZip}`,
            `<div style="font-family: Arial, Helvetica, sans-serif; line-height:1.6; color:#222;">
               <p>A discharge referral was received but was sent to <strong>ZERO providers</strong> and needs manual routing.</p>
               <p><strong>Reason:</strong> ${unroutedReason}</p>
               <p><strong>Referral ID:</strong> ${id}<br />
               <strong>Patient ZIP:</strong> ${patientZip}<br />
               <strong>Care type requested:</strong> ${careTypeLabel}<br />
               <strong>Urgency:</strong> ${String(urgency || '').trim()}<br />
               <strong>Facility:</strong> ${String(facility || '').trim()}<br />
               <strong>Planner:</strong> ${String(planner_name || '').trim()} &lt;${String(planner_email || '').trim()}&gt;</p>
               <p>The referral is saved with status "new" and is visible in the admin discharge referral list.
                  Patient details are deliberately not included in this email.</p>
             </div>`
          );
        } catch (mailErr) {
          console.error('Discharge referral manual-routing email failed', mailErr);
        }
        await logAdminAction(
          'system', 'DISCHARGE_REFERRAL_UNROUTED', patientZip,
          { referralId: id, reason: unroutedReason, careType: care_type, notified: 0 },
          hashIp(req.ip || '')
        );
      }
    }
    res.json({ ok: true });
  } catch (err) {
    console.error('Discharge referral failed', err);
    res.status(500).json({ error: 'Could not submit referral. Please try again.' });
  }
});

// GET /api/admin/discharge-referrals — list all referrals (admin only)
app.get('/api/admin/discharge-referrals', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    await ensureDischargeReferralTable();
    const rows = await prisma.$queryRawUnsafe(
      `SELECT * FROM "DischargeReferral" ORDER BY submitted_at DESC`
    );
    res.json(rows);
  } catch (err) {
    console.error('Discharge referrals fetch failed', err);
    res.status(500).json({ error: 'Could not load referrals.' });
  }
});

// DELETE /api/admin/discharge-referrals/:id — delete a referral (admin only)
app.delete('/api/admin/discharge-referrals/:id', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    await ensureDischargeReferralTable();
    await prisma.$executeRawUnsafe(`DELETE FROM "DischargeReferral" WHERE id = $1`, req.params.id);
    res.json({ ok: true });
  } catch (err) {
    console.error('Discharge referral delete failed', err);
    res.status(500).json({ error: 'Could not delete referral.' });
  }
});

// PATCH /api/admin/discharge-referrals/:id/status — update referral status (admin only)
app.patch('/api/admin/discharge-referrals/:id/status', async (req, res) => {
  if (!hasAdminAccess(req, ['add', 'remove', 'dash', 'audit', 'main'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const { id } = req.params;
  const status = String(req.body?.status || '').trim().toLowerCase();
  if (!['new', 'contacted', 'matched', 'closed'].includes(status)) {
    return res.status(400).json({ error: 'Invalid status. Must be new, contacted, matched, or closed.' });
  }
  try {
    await ensureDischargeReferralTable();
    await prisma.$executeRawUnsafe(
      `UPDATE "DischargeReferral" SET status = $1 WHERE id = $2`,
      status, id
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('Discharge referral status update failed', err);
    res.status(500).json({ error: 'Could not update status.' });
  }
});

app.get('/robots.txt', (_req, res) => {
  res.type('text/plain').send(`User-agent: *
Allow: /
Sitemap: ${CANONICAL_DOMAIN}/sitemap.xml
Sitemap: ${CANONICAL_DOMAIN}/sitemap-pages.xml
Sitemap: ${CANONICAL_DOMAIN}/sitemap-locations.xml
`);
});

app.get('/llms.txt', (_req, res) => {
  res.sendFile(path.join(__dirname, 'llms.txt'));
});

app.get('/llms', (_req, res) => {
  res.sendFile(path.join(__dirname, 'views', 'llms.html'));
});

Promise.all([
  ensureDashboardGrants(prisma),
  require('./provider-quality-work').ensureQualityWork(prisma),
  ensureWaitlistTable(),
  ensureJobLeadTable(),
  ensureDischargeReferralTable(),
  ensureTestimonialsTable()
]).catch((err) => console.error('Table setup failed:', err)).finally(() => {
  app.listen(PORT, () => {
    console.log(`Best Hospice and Home Health server running on http://localhost:${PORT}`);
    fixTusconProviderData();
    if (!EMAIL_ENABLED) {
      console.log('Email not configured: set SENDGRID_API_KEY and SENDGRID_FROM_EMAIL (optional: SENDGRID_REPLY_TO)');
    }
    if (!NEWSLETTER_UNSUBSCRIBE_SECRET) {
      console.warn('NEWSLETTER_UNSUBSCRIBE_SECRET is not set. Newsletter unsubscribe tokens will use an insecure default. Set this env var in production.');
    }
    // Newsletter cron: every other Tuesday at 13:00 ET (18:00 UTC)
    cron.schedule('0 18 * * 2', () => {
      runNewsletterPipeline(prisma).catch((err) => {
        console.error('Newsletter cron pipeline error:', err.message);
      });
    }, { timezone: 'UTC' });
  });
});
