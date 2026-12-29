'use strict';
(() => {
  const cards = [...document.querySelectorAll('.destination')];
  const tabs = [...document.querySelectorAll('[data-go]')];
  const names = tabs.map(tab => tab.textContent.trim());
  let current = 0;
  function select(index) {
    current = (index + cards.length) % cards.length;
    const narrow = window.innerWidth <= 700;
    cards.forEach((card, i) => {
      let distance = (i - current + cards.length) % cards.length;
      if (distance > cards.length / 2) distance -= cards.length;
      const active = distance === 0;
      card.classList.toggle('active', active);
      card.style.setProperty('--x', `${distance * (narrow ? 235 : 285)}px`);
      card.style.setProperty('--y', `${Math.abs(distance) * 23}px`);
      card.style.setProperty('--scale', String(1 - Math.abs(distance) * .13));
      card.style.setProperty('--z', String(5 - Math.abs(distance)));
      card.style.setProperty('--opacity', active ? '1' : Math.abs(distance) > 2 ? '0' : '.85');
      card.inert = Math.abs(distance) > 2;
      card.querySelector('button').tabIndex = active ? 0 : -1;
      card.querySelector('button').setAttribute('aria-pressed', String(active));
      const link = card.querySelector('a');
      link.tabIndex = active ? 0 : -1;
      link.setAttribute('aria-hidden', String(!active));
    });
    tabs.forEach((tab, i) => tab.setAttribute('aria-pressed', String(i === current)));
    const position = document.getElementById('position');
    position.replaceChildren(document.createTextNode(`${String(current + 1).padStart(2,'0')} / ${String(cards.length).padStart(2,'0')} `));
    const label = document.createElement('span'); label.textContent = names[current]; position.append(label);
  }
  document.documentElement.classList.add('enhanced');
  cards.forEach((card, i) => card.querySelector('button').addEventListener('click', () => select(i)));
  tabs.forEach((tab, i) => tab.addEventListener('click', () => select(i)));
  document.getElementById('previous').addEventListener('click', () => select(current - 1));
  document.getElementById('next').addEventListener('click', () => select(current + 1));
  document.querySelector('.explorer').addEventListener('keydown', event => {
    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
      event.preventDefault(); select(current + (event.key === 'ArrowRight' ? 1 : -1));
      cards[current].querySelector('button').focus({preventScroll:true});
    }
  });
  let start = null;
  const deck = document.getElementById('deck');
  deck.addEventListener('touchstart', event => {const t=event.changedTouches[0];start={x:t.clientX,y:t.clientY};}, {passive:true});
  deck.addEventListener('touchend', event => {
    if (!start) return; const t=event.changedTouches[0], dx=t.clientX-start.x, dy=t.clientY-start.y;
    if (Math.abs(dx)>60 && Math.abs(dx)>Math.abs(dy)*1.5) select(current+(dx<0?1:-1));
    start=null;
  }, {passive:true});
  window.addEventListener('resize', () => select(current));
  select(0);
})();
