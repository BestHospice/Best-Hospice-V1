// Local filtering only. Queries never leave the browser or enter the URL.
(() => {
  const box = document.querySelector('.az-agencies');
  if (!box) return;
  const field = box.querySelector('[data-az-find]');
  const input = field.querySelector('input');
  const status = field.querySelector('[role=status]');
  const rows = Array.from(box.querySelectorAll('tbody tr'), row => ({row, label:row.querySelector('th').textContent.toLowerCase()}));
  function filter() {
    const words = input.value.trim().toLowerCase().split(/\s+/);
    let shown = 0;
    for (const {row,label} of rows) {
      row.hidden = !words.every(w => label.includes(w));
      if (!row.hidden) shown++;
    }
    status.textContent = shown ? shown+' of '+rows.length+' shown' : 'No matches. Try part of the name or clear your search.';
  }
  input.addEventListener('input',filter);
  box.addEventListener('toggle',()=>{ if (box.open) filter(); });
  field.hidden = false;
  filter();
  function openLink() {
    if (location.hash === '#agency-scores') box.open = true;
  }
  window.addEventListener('hashchange',openLink);
  openLink();
})();
