(() => {
  const print = document.getElementById('print-report');
  print.hidden = false;
  print.addEventListener('click',()=>window.print());
  const copy = document.getElementById('cite');
  if (!navigator.clipboard?.writeText) return;
  copy.hidden = false;
  copy.addEventListener('click',async()=>{
    const status = document.getElementById('copy-status');
    try {
      await navigator.clipboard.writeText(document.querySelector('.cite p').textContent+' '+document.querySelector('.cite a').href);
      status.textContent='Citation copied.';
    } catch { status.textContent='Select the citation and link above to copy them.'; }
  });
})();
