// Use the same validation on the three family forms, the results page and the API.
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

if (typeof module !== 'undefined') {
  module.exports = { careContactError };
} else {
  const phone = document.querySelector('input[name="contactPhone"]');
  const email = document.querySelector('input[name="contactEmail"]');
  if (phone && email) {
    const validate = () => {
      const phoneError = careContactError(phone.value);
      phone.setCustomValidity(phoneError);
      email.setCustomValidity(phoneError ? '' : careContactError(phone.value, email.value));
    };
    phone.addEventListener('input', validate);
    email.addEventListener('input', validate);
    phone.form.addEventListener('submit', event => {
      validate();
      if (!phone.form.reportValidity()) {
        event.preventDefault();
        event.stopImmediatePropagation();
        return;
      }
      // Native validation runs first. Keep contact fields out of HTTP URLs.
      // The results document consumes and clears the fragment before any tags.
      if (phone.form.getAttribute('action') === 'search-results.html') {
        const fields = new URLSearchParams(new FormData(phone.form));
        window.location.assign('search-results.html#request=' + fields.toString());
        event.preventDefault();
      }
    }, true);
  }
}
