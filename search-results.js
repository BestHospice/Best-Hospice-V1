let providerDirectory = [];
let remoteProvidersLoaded = false;
let turnstileToken = null;
let turnstileWidgetId = null;
let TURNSTILE_SITE_KEY = null;
let pendingCaptchaResolve = null;
let pendingCaptchaReject = null;

let currentNearbyProviders = [];
let currentLeadId = null;
let currentZip = '';
let currentScope;
let currentTimeline = '';
let currentContactEmail = '';
let currentContactPhone = '';
let currentContactName = '';
let currentGeoLabel = '';
let currentSessionId = '';

// The map is optional. Load it only after the server accepts the request.
// Slow or blocked third-party assets must not delay matching or notifications.
let map = null;
function loadResultsMap(geo, centers) {
  const column = mapSection.querySelector('.map-col');
  if (!column) return;
  column.hidden = true;
  mapSection.style.gridTemplateColumns = 'minmax(0,1fr)';
  if (!centers.length) return;
  function loadAsset(type, file) {
    return new Promise((resolve, reject) => {
      const el = document.createElement(type);
      el.onload = resolve;
      el.onerror = reject;
      const url = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.' + file;
      if (type === 'link') { el.rel = 'stylesheet'; el.href = url; }
      else el.src = url;
      document.head.appendChild(el);
    });
  }
  Promise.all([loadAsset('link', 'css'), loadAsset('script', 'js')]).then(() => {
    column.hidden = false;
    mapSection.style.gridTemplateColumns = '';
    map = L.map('map', { scrollWheelZoom: true }).setView([geo.lat, geo.lon], 11);
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 19, attribution: '&copy; OpenStreetMap contributors'
    }).addTo(map);
    const items = resultsList.querySelectorAll('li.result');
    centers.forEach((center, index) => {
      const item = items[index];
      if (!item || !Number.isFinite(Number(center.lat)) || !Number.isFinite(Number(center.lon))) return;
      const marker = L.marker([center.lat, center.lon]).addTo(map);
      const content = item.cloneNode(true);
      marker.bindPopup(content);
      item.addEventListener('mouseenter', () => marker.openPopup());
      item.addEventListener('mouseleave', () => marker.closePopup());
      item.addEventListener('click', () => {
        map.setView([center.lat, center.lon], 15, { animate: true });
        marker.openPopup();
      });
    });
    refreshMapLayout();
  }).catch(() => {
    map = null;
    column.hidden = true;
    mapSection.style.gridTemplateColumns = 'minmax(0,1fr)';
  });
}

const resultsList = document.getElementById('results');
const statusEl = document.getElementById('status');
const leadConfirmation = document.getElementById('lead-confirmation');
const notifyMini = document.getElementById('notify-mini');
const mapSection = document.getElementById('map-section');

const reassuranceCard = document.getElementById('reassurance-card');
const reassuranceMessage = document.getElementById('reassurance-message');
const backToSearch = document.getElementById('back-to-search');

const optionalCard = document.getElementById('optional-details-card');
const optionalForm = document.getElementById('optional-details-form');
const detailsSkipBtn = document.getElementById('details-skip');
const detailsStatus = document.getElementById('details-status');
const detailName = document.getElementById('detail-name');
const detailRelationship = document.getElementById('detail-relationship');
const detailCareType = document.getElementById('detail-caretype');
const detailNotes = document.getElementById('detail-notes');
const captchaContainer = document.getElementById('captcha-container');
const noProvidersCard = document.getElementById('no-providers-card');
const noProviderCityEl = document.getElementById('no-provider-city');
const waitlistSubmitBtn = document.getElementById('waitlist-submit');
const waitlistStatusEl = document.getElementById('waitlist-status');

function refreshMapLayout() {
  if (!map) return;
  try {
    requestAnimationFrame(() => map.invalidateSize());
    setTimeout(() => map.invalidateSize(), 120);
    setTimeout(() => map.invalidateSize(), 320);
  } catch (_err) {
    // ignore
  }
}

function setStatus(message, isError = false) {
  if (!statusEl) return;
  statusEl.textContent = isError ? message : '';
  statusEl.style.color = isError ? '#b91c1c' : '#4b5563';
}

function setDetailsStatus(message, isError = false) {
  if (!detailsStatus) return;
  detailsStatus.textContent = message;
  detailsStatus.style.color = isError ? '#b91c1c' : '#4b5563';
}

function websiteAnchor(url) {
  if (!url) return '';
  const trimmed = url.trim();
  const href = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  return `<a href="${href}" target="_blank" rel="noopener">Website - click here</a>`;
}

// Returns '' for anything unrecognised rather than defaulting to 'Hospice Care'.
// Both call sites already guard on a falsy value, so an unknown or future care
// type now renders no label instead of mislabelling an agency to a family.
function formatCareType(value) {
  const type = String(value || '').toLowerCase();
  if (type === 'hospice' || type === 'hospice-care') return 'Hospice Care';
  if (type === 'palliative' || type === 'palliative-care') return 'Palliative Care';
  if (type === 'home' || type === 'home-care') return 'Home Care';
  return '';
}


function parseServiceZipCodes(value) {
  return String(value || '')
    .split(/[\s,;\n\r\t]+/)
    .map((z) => z.trim())
    .filter((z) => /^\d{5}$/.test(z));
}

function providerMatchesCoverage(provider, distanceKm, searchRadiusKm, searchZip) {
  const zipCoverage = parseServiceZipCodes(provider?.serviceZipCodes);
  const hasZipCoverage = zipCoverage.length > 0;
  const zipMatch = /^\d{5}$/.test(searchZip || '') && zipCoverage.includes(String(searchZip));
  if (hasZipCoverage) return zipMatch; // ZIP list present => ZIP-only matching
  const providerRadius = provider?.serviceRadiusKm || searchRadiusKm;
  const effectiveRadius = Math.min(searchRadiusKm, providerRadius);
  return distanceKm <= effectiveRadius;
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const toRad = (v) => (v * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

function getNearbyProviders(lat, lon, providers, radiusKm, searchZip) {
  return providers
    .map((p) => ({ ...p, distance: haversineKm(lat, lon, p.lat, p.lon) }))
    .filter((p) => providerMatchesCoverage(p, p.distance, radiusKm, searchZip))
    .sort((a, b) => {
      return (a.distance || 0) - (b.distance || 0);
    });
}

async function geocodeZip(zip) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(`/api/geocode?zip=${encodeURIComponent(zip)}`, { signal: controller.signal });
    if (response.status === 404) return null;
    if (!response.ok) throw new Error('ZIP lookup failed');
    return await response.json();
  } finally {
    clearTimeout(timeout);
  }
}

async function loadRemoteProviders() {
  if (remoteProvidersLoaded) return;
  const res = await fetch('/api/search/providers');
  if (!res.ok) throw new Error('Failed to load providers');
  const data = await res.json();
  providerDirectory = Array.isArray(data) ? data : (Array.isArray(data.providers) ? data.providers : []);
  remoteProvidersLoaded = true;
}

function renderResults(centers, label) {
  resultsList.innerHTML = '';
  if (!centers.length) {
    setStatus('', false);
    return;
  }
  centers.forEach((center, index) => {
    const item = document.createElement('li');
    item.className = 'result';
    const milesAway = center.distance ? (center.distance * 0.621371).toFixed(1) + ' mi away' : '';
    item.innerHTML = `
      <p class="result-title">${index + 1}. ${center.name}</p>
      <p class="result-meta">
        ${center.careType ? `<span>${formatCareType(center.careType)}</span>` : ''}
        <span>${center.address || 'Address not listed'}</span>
        <span>${milesAway}</span>
        ${center.phone ? `<span>Phone: <a href="tel:${center.phone}">${center.phone}</a></span>` : ''}
        ${center.email ? `<span>Email: <a href="mailto:${center.email}">${center.email}</a></span>` : ''}
        ${center.website ? `<span>${websiteAnchor(center.website)}</span>` : ''}
      </p>
    `;
    resultsList.appendChild(item);
  });
  setStatus(`${centers.length} directory listings near you (${label}).`);
}

async function loadTurnstileSiteKey() {
  try {
    const res = await fetch('/api/config/turnstile');
    if (!res.ok) throw new Error('No captcha config');
    const data = await res.json();
    TURNSTILE_SITE_KEY = data.siteKey;
  } catch (_err) {
    TURNSTILE_SITE_KEY = null;
  }
}

function ensureCaptchaWidget() {
  if (!TURNSTILE_SITE_KEY || !window.turnstile) return;
  if (turnstileWidgetId) return;
  captchaContainer.classList.remove('hidden');
  turnstileWidgetId = window.turnstile.render('#turnstile-widget', {
    sitekey: TURNSTILE_SITE_KEY,
    callback: function (token) {
      turnstileToken = token;
      if (pendingCaptchaResolve) {
        pendingCaptchaResolve(token);
        pendingCaptchaResolve = null;
        pendingCaptchaReject = null;
      }
    },
    'error-callback': function () {
      if (pendingCaptchaReject) pendingCaptchaReject(new Error('Captcha failed'));
    },
    'expired-callback': function () {
      turnstileToken = null;
    }
  });
}

async function getCaptchaToken() {
  if (!TURNSTILE_SITE_KEY) throw new Error('Captcha not configured');
  if (turnstileToken) return turnstileToken;
  ensureCaptchaWidget();
  setStatus('Please complete the verification to notify providers.');
  return new Promise((resolve, reject) => {
    pendingCaptchaResolve = resolve;
    pendingCaptchaReject = reject;
  });
}

function splitName(fullName) {
  const clean = String(fullName || '').trim();
  if (!clean) return { firstName: '', lastName: '' };
  const parts = clean.split(/\s+/);
  return {
    firstName: parts[0] || '',
    lastName: parts.slice(1).join(' ')
  };
}

function extractCityFromLabel(label, zip) {
  const parts = String(label || '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  if (!parts.length) return 'your area';
  const zipStr = String(zip || '').trim();
  for (const part of parts) {
    if (part === zipStr || /^\d{5}$/.test(part)) continue;
    if (/county/i.test(part)) continue;
    if (/united states/i.test(part)) continue;
    return part;
  }
  return parts[0] || 'your area';
}

function revealFinalScreen() {
  reassuranceCard?.classList.add('hidden');
  optionalCard?.classList.add('hidden');
  noProvidersCard?.classList.add('hidden');
  mapSection.classList.remove('hidden');
  leadConfirmation.textContent =
    "Your request has been received. We’re sending it to matched providers. You can review the local listings below while you wait.";
  leadConfirmation.classList.remove('hidden');
  if (notifyMini.textContent.trim()) notifyMini.classList.remove('hidden');
  refreshMapLayout();
  mapSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function showResultsWithOptionalPrompt() {
  reassuranceCard?.classList.add('hidden');
  noProvidersCard?.classList.add('hidden');
  mapSection.classList.remove('hidden');
  optionalCard?.classList.remove('hidden');
  leadConfirmation.textContent =
    "Your request has been received. We’re sending it to matched providers. You can review the local listings below while you wait.";
  leadConfirmation.classList.remove('hidden');
  if (notifyMini.textContent.trim()) notifyMini.classList.remove('hidden');
  if (typeof window.trackBhhhEvent === 'function') {
    window.trackBhhhEvent('search_results_loaded', {
      eventValue: 'results_with_optional_prompt',
      metadata: { providers: currentNearbyProviders.length }
    });
  }
  refreshMapLayout();
  mapSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function showNoProvidersState(cityName) {
  reassuranceCard?.classList.add('hidden');
  optionalCard?.classList.add('hidden');
  mapSection.classList.add('hidden');
  if (noProviderCityEl) noProviderCityEl.textContent = cityName || 'your area';
  const heading = document.querySelector('.hero-text h1');
  const tagline = document.querySelector('.hero-text .tagline');
  if (heading) heading.textContent = 'Your care request';
  if (tagline) tagline.textContent = 'Best Hospice can help you explore local options.';
  if (waitlistStatusEl) waitlistStatusEl.textContent = '';
  noProvidersCard?.classList.remove('hidden');
  if (typeof window.trackBhhhEvent === 'function') {
    window.trackBhhhEvent('search_results_loaded', {
      eventValue: 'no_providers'
    });
  }
  noProvidersCard?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function toRelationshipValue(inputValue) {
  if (inputValue === 'me') return 'me';
  if (inputValue === 'loved-one') return 'loved-one';
  if (inputValue === 'spouse') return 'loved-one';
  return 'other';
}

async function notifyInitialLead() {
  const nameParts = splitName(currentContactName);
  const res = await fetch('/api/notify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      mode: 'initial',
      careScope: currentScope,
      attribution: (typeof window !== 'undefined' && window.bhAttribution) ? window.bhAttribution() : null,
      zip: currentZip,
      providers: currentNearbyProviders.map((p) => ({
        id: p.id,
        name: p.name,
        address: p.address,
        email: p.email,
        phone: p.phone || '',
        website: p.website || '',
        lat: p.lat,
        lon: p.lon
      })),
      answers: {
        timeline: currentTimeline,
        contactEmail: currentContactEmail,
        contactPhone: currentContactPhone || '',
        relationship: 'other',
        fullName: {
          first: nameParts.firstName,
          last: nameParts.lastName
        }
      },
      captchaToken: turnstileToken,
      sessionId: currentSessionId || null
    })
  });
  if (!res.ok) throw new Error('Initial notify failed');
  return res.json();
}

async function notifyEnhancedDetails(detailsAnswers) {
  const res = await fetch('/api/notify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      mode: 'details',
      careScope: currentScope,
      attribution: (typeof window !== 'undefined' && window.bhAttribution) ? window.bhAttribution() : null,
      leadId: currentLeadId,
      zip: currentZip,
      providers: currentNearbyProviders.map((p) => ({
        id: p.id,
        name: p.name,
        address: p.address,
        email: p.email,
        phone: p.phone || '',
        website: p.website || '',
        lat: p.lat,
        lon: p.lon
      })),
      answers: detailsAnswers,
      sessionId: currentSessionId || null
    })
  });
  if (!res.ok) throw new Error('Enhanced details notify failed');
  return res.json();
}

async function handleOptionalDetailsSubmit(event) {
  event.preventDefault();
  if (!currentNearbyProviders.length || !currentLeadId) {
    setDetailsStatus('Please run a provider search first.', true);
    return;
  }
  if (!detailRelationship.value || !detailCareType.value) {
    setDetailsStatus('Please select who needs care and care type.', true);
    return;
  }

  const nameParts = splitName(detailName.value);
  const answers = {
    relationship: toRelationshipValue(detailRelationship.value),
    careType: [detailCareType.value],
    services: [],
    moreDetails: detailNotes.value.trim() || '',
    contactEmail: currentContactEmail,
    contactPhone: currentContactPhone,
    timeline: currentTimeline,
    fullName: {
      first: nameParts.firstName,
      last: nameParts.lastName
    }
  };

  try {
    setDetailsStatus('Sending additional details...');
    await notifyEnhancedDetails(answers);
    if (typeof window.trackBhhhEvent === 'function') {
      window.trackBhhhEvent('form_submit_details', {
        eventValue: 'optional_details_submitted'
      });
    }
    setDetailsStatus('Thank you! Providers now have more details to assist you.');
    revealFinalScreen();
  } catch (err) {
    console.error(err);
    setDetailsStatus('Could not send additional details. Please try again.', true);
  }
}

async function startResultsFlow() {
  try {
    const params = careRequestParams;
    currentScope = params.get('careScope') ?? undefined;
    if (currentScope && currentScope !== 'any' && careScopeLabel(currentScope)) {
      detailCareType.value = careScopeLabel(currentScope);
    }
    currentZip = (params.get('zip') || '').trim();
    currentTimeline = (params.get('timeline') || '').trim();
    currentContactEmail = (params.get('contactEmail') || '').trim();
    currentContactPhone = (params.get('contactPhone') || '').trim();
    currentContactName = (params.get('contactName') || '').trim();
    currentSessionId = (params.get('sessionId') || '').trim();
    if (!currentSessionId && typeof window.getBhhhSessionId === 'function') {
      try { currentSessionId = window.getBhhhSessionId(); } catch (_) {}
    }

    const contactError = careContactError(currentContactPhone, currentContactEmail);
    if (!/^\d{5}$/.test(currentZip) || !currentTimeline || contactError ||
        (currentScope !== undefined && (!careScopeLabel(currentScope) || params.get('consent') !== 'on'))) {
      setStatus('Missing required search details. Please start again.', true);
      reassuranceCard.classList.remove('hidden');
      reassuranceMessage.textContent = contactError || 'Please return to the search page and enter your ZIP code and timing.';
      backToSearch?.classList.remove('hidden');
      return;
    }

    // A completed ZIP lookup with an empty recipient list has already
    // checked coverage. Save directly, even if a second lookup would fail.
    if (currentScope && params.get('previewIds') === '') {
      showNoProvidersState(currentZip);
      setStatus('', false);
      await saveCoverageRequest();
      return;
    }

    reassuranceCard.classList.remove('hidden');
    reassuranceMessage.textContent = 'We are matching providers in your area now...';
    setStatus('Searching local providers...');

    const geo = await geocodeZip(currentZip);
    if (!geo) {
      window.trackBhhhEvent?.('care_request_error');
      setStatus('Could not find that ZIP. Please try again.', true);
      reassuranceMessage.textContent = 'We could not find that ZIP code. Please check where care is needed and try again.';
      backToSearch?.classList.remove('hidden');
      return;
    }
    currentGeoLabel = geo.label || '';

    const radiusKm = 96.6;
    await loadRemoteProviders();
    const directoryHits = getNearbyProviders(geo.lat, geo.lon, providerDirectory, radiusKm, currentZip);
    // Only narrow after deduplicating, exactly as in the ZIP preview.
    const preview = params.has('previewIds') ? new Set(params.get('previewIds').split(',')) : null;

    const unique = [];
    const seen = new Set();
    for (const p of directoryHits) {
      const key = `${p.name}-${p.lat}-${p.lon}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (!p.id || !p.email || !matchesCareScope(p, currentScope) || (preview && !preview.has(p.id))) continue;
      unique.push(p);
    }
    unique.sort((a, b) => {
      return (a.distance || 0) - (b.distance || 0);
    });

    currentNearbyProviders = unique;
    const cityName = extractCityFromLabel(geo.label, currentZip);
    if (!currentNearbyProviders.length) {
      showNoProvidersState(cityName);
      setStatus('', false);
      await saveCoverageRequest();
      return;
    }


    const contactTarget = [currentContactPhone, currentContactEmail].filter(Boolean).join(' or ');

    try {
      await Promise.race([
        getCaptchaToken(),
        new Promise((_, reject) => setTimeout(() => reject(new Error('captcha timeout')), 4000))
      ]);
    } catch (_captchaErr) {
      // captcha optional — proceed without it
    }

    // Notify first, then say so. This used to run the other way round: the
    // page told the family "You're all set! The providers below have been
    // notified" before the notify request was even sent, so when /api/notify
    // failed they saw a confident confirmation and a contradictory error at
    // the same time, and nobody had actually been contacted.
    const initialResult = await notifyInitialLead();
    if (initialResult?.ok !== true) throw new Error('Request not confirmed');
    if (initialResult.deduplicated) {
      window.trackBhhhEvent?.('care_duplicate');
      setStatus('Request already received.');
      reassuranceMessage.textContent = 'We received this request within the last 24 hours. Please call (205) 739-1592 if you need help with an update.';
      backToSearch?.classList.remove('hidden');
      return;
    }
    currentLeadId = initialResult.leadId || null;

    // The SERVER is authoritative about who was notified. It re-derives
    // eligibility from the submitted ZIP against its own provider records, so its
    // count can legitimately be lower than the number of cards drawn here - a
    // provider sitting right on the radius boundary, or one who has since paused
    // lead intake. Reporting the browser's own count would overstate what
    // actually happened.
    const notifiedCount = initialResult.notified;
    if (!initialResult.waitlisted && (!Number.isInteger(notifiedCount) || notifiedCount < 0 ||
        (notifiedCount > 0 && (!initialResult.queued || !initialResult.leadId || initialResult.mode !== 'initial')))) {
      throw new Error('Notification status not confirmed');
    }

    if (initialResult.waitlisted || notifiedCount === 0) {
      // Nobody was eligible once the server checked. Say so plainly rather than
      // claiming a notification that did not happen; the server has already
      // recorded the coverage request and alerted the team.
      showNoProvidersState(cityName);
      if (initialResult.waitlisted) confirmCoverageRequest();
      else await saveCoverageRequest();
      setStatus('', false);
      return;
    }

    try { window.trackBhhhAcceptedRequest?.(initialResult); } catch (_) {}
    window.trackBhhhEvent?.('care_matched');
    const providerWord = notifiedCount === 1 ? 'provider' : 'providers';
    reassuranceMessage.textContent = `Your request has been received and is being sent to ${notifiedCount} matched ${providerWord} near ${cityName}. They can contact you at ${contactTarget}.`;
    notifyMini.textContent = `Your request is being sent to ${notifiedCount} matched ${providerWord} near ${cityName}.`;
    setStatus(`Your request is being sent to ${notifiedCount} ${providerWord} near ${geo.label}.`);
    showResultsWithOptionalPrompt();
    // An optional directory error cannot reverse an accepted request.
    try {
      renderResults(unique, geo.label);
      loadResultsMap(geo, unique);
    } catch (_) {
      setStatus('The local directory could not load. Your request was received.', true);
    }
  } catch (err) {
    console.error(err);
    // Never leave a "you're all set" message up when the notification failed.
    leadConfirmation?.classList.add('hidden');
    notifyMini?.classList.add('hidden');
    optionalCard?.classList.add('hidden');
    window.trackBhhhEvent?.('care_request_error');
    if (reassuranceCard && !reassuranceCard.classList.contains('hidden')) {
      reassuranceMessage.textContent = 'We couldn’t confirm your request. Please call us to check before submitting again.';
      backToSearch?.classList.remove('hidden');
    } else {
      setStatus('We couldn’t confirm your request. Please call (205) 739-1592 to check before submitting again.', true);
    }
  }
}

detailsSkipBtn?.addEventListener('click', () => {
  revealFinalScreen();
});

function confirmCoverageRequest() {
  window.trackBhhhEvent?.('coverage_saved');
  waitlistSubmitBtn.style.display = 'none';
  waitlistSubmitBtn.disabled = true;
  waitlistStatusEl.textContent = 'Best Hospice received your request. Our team can follow up by phone to help you find care.';
  waitlistStatusEl.style.color = '#0f766e';
}

async function saveCoverageRequest() {
  waitlistSubmitBtn.disabled = true;
  waitlistStatusEl.textContent = 'Submitting...';
  waitlistStatusEl.style.color = '#4b5563';
  try {
    const cityName = extractCityFromLabel(currentGeoLabel, currentZip);
    const res = await fetch('/api/waitlist/notify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        zip: currentZip,
        city: cityName,
        attribution: window.bhAttribution?.() || null,
        timeline: currentScope && currentScope !== 'any'
          ? careScopeLabel(currentScope) + ' | ' + currentTimeline : currentTimeline,
        contactEmail: currentContactEmail,
        contactPhone: currentContactPhone
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok !== true) throw new Error('Unconfirmed request');
    confirmCoverageRequest();
  } catch (_) {
    window.trackBhhhEvent?.('care_request_error');
    waitlistStatusEl.textContent = 'We could not confirm your request. Please try again or call (205) 739-1592.';
    waitlistStatusEl.style.color = '#b91c1c';
    waitlistSubmitBtn.disabled = false;
    waitlistSubmitBtn.style.display = '';
  }
}

waitlistSubmitBtn?.addEventListener('click', saveCoverageRequest);

optionalForm?.addEventListener('submit', handleOptionalDetailsSubmit);

function injectMainMenuButton() {
  if (document.getElementById('main-menu-btn')) return;
  const btn = document.createElement('a');
  btn.id = 'main-menu-btn';
  btn.href = '/';
  btn.textContent = 'Main Menu';
  Object.assign(btn.style, {
    position: 'fixed',
    right: '16px',
    bottom: '16px',
    padding: '10px 14px',
    background: '#0f766e',
    color: '#fff',
    borderRadius: '999px',
    fontWeight: '700',
    boxShadow: '0 10px 18px rgba(0,0,0,0.12)',
    textDecoration: 'none',
    zIndex: '9999'
  });
  document.body.appendChild(btn);
}

window.addEventListener('load', injectMainMenuButton);
window.addEventListener('resize', refreshMapLayout);

(async () => {
  await loadTurnstileSiteKey();
  await startResultsFlow();
})();
