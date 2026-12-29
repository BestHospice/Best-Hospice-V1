// Use the same validation on the family forms, the results page and the API.
function careContactError(phone, email) {
  const raw = typeof phone === 'string' ? phone.trim() : '';
  const digits = raw.replace(/[ ().-]/g, '');
  const domestic = /^(?:\+?1)?\d{10}$/.test(digits);
  const international = /^\+[2-9]\d{7,14}$/.test(digits);
  if (raw.length > 40 || !(domestic || international)) {
    return 'Enter a 10-digit phone number with area code, or include your international country code starting with +.';
  }
  if (email == null || (typeof email === 'string' && !email.trim())) return '';
  if (typeof email !== 'string' || email.length > 254 ||
      !/^[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+$/.test(email.trim())) {
    return 'Enter a valid email address or leave it blank.';
  }
  return '';
}

// A family's selection can only narrow the existing, free coverage rules.
// Existing requests without this field retain the general contact option.
function careScopeLabel(scope) {
  if (scope === 'hospice') return 'Hospice Care';
  if (scope === 'home') return 'Home Care';
  if (scope === 'palliative') return 'Palliative Care';
  if (scope === undefined || scope === 'any') return 'Not sure';
  return null;
}
function matchesCareScope(provider, scope) {
  if (!careScopeLabel(scope)) return false;
  if (scope === undefined || scope === 'any') return true;
  const type = String(provider.careType || '').trim().toLowerCase();
  return type === scope || type === scope + '-care';
}

if (typeof module !== 'undefined') {
  module.exports = { careContactError, careScopeLabel, matchesCareScope };
} else {
  const phone = document.querySelector('input[name="contactPhone"]');
  const email = document.querySelector('input[name="contactEmail"]');
  if (phone && email) {
    const form = phone.form;
    const cityRequest = form.hasAttribute('data-city-request');
    const validate = () => {
      const phoneError = careContactError(phone.value);
      phone.setCustomValidity(phoneError);
      email.setCustomValidity(phoneError ? '' : careContactError(phone.value, email.value));
    };
    phone.addEventListener('input', validate);
    email.addEventListener('input', validate);
    email.addEventListener('invalid', () => {
      const optional = email.closest('details');
      if (optional) optional.open = true;
    });
    form.addEventListener('submit', event => {
      validate();
      if (!form.reportValidity()) {
        event.preventDefault();
        event.stopImmediatePropagation();
        return;
      }
      // Native validation runs first. Keep contact fields out of HTTP URLs.
      // The results document consumes and clears the fragment before any tags.
      if (cityRequest || form.getAttribute('action') === 'search-results.html') {
        event.preventDefault();
        const fields = new URLSearchParams(new FormData(form));
        window.location.assign('/search-results.html#request=' + fields.toString());
      }
    }, true);
    // Leave the call fallback visible if the script fails to load.
    if (cityRequest || form.getAttribute('action') === 'search-results.html') {
      form.querySelector('button[type="submit"]').disabled = false;
      const fallback = form.querySelector('[data-call-fallback]');
      if (fallback) fallback.hidden = true;
    }
  }
}
