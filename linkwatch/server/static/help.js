// Help search: results as you type, ranked the same way as helpdocs.search() on the server (which answers the form
// when JavaScript is off). Arrow keys move through the results, Enter opens the highlighted one.
(function () {
  const form = document.querySelector('[data-help-search]');
  if (!form) return;
  const input = form.querySelector('[data-help-q]');
  const box = document.querySelector('[data-help-results]');
  let index = null, loading = null, hits = [], cur = -1;

  function load() {
    if (index) return Promise.resolve(index);
    if (!loading) loading = fetch('/help/index.json', {credentials: 'same-origin'}).then(r => r.json()).then(d => (index = d));
    return loading;
  }
  const esc = s => String(s).replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]));
  const terms = q => (q.toLowerCase().match(/[a-z0-9][a-z0-9.+\/-]*/g) || []).filter(t => t.length > 1 || /^\d+$/.test(t));
  const reEsc = s => s.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&');
  const count = (hay, t) => { let n = 0, i = 0; while ((i = hay.indexOf(t, i)) >= 0) { n++; i += t.length; } return n; };

  function search(q) {
    const ts = terms(q);
    if (!ts.length) return [];
    const phrase = ts.join(' ');
    const out = [];
    for (const e of index) {
      const title = e.t.toLowerCase(), ct = e.ct.toLowerCase(), kw = (e.k || '').toLowerCase(), text = e.x.toLowerCase();
      let score = 0;
      for (const t of ts) {
        let hit = 0;
        if (title.includes(t)) hit += 10 + (new RegExp('\\b' + reEsc(t)).test(title) ? 5 : 0);
        if (ct.includes(t)) hit += 3;
        if (kw.includes(t)) hit += 4;
        const n = count(text, t);
        if (n) hit += 1 + Math.min(n, 8) * 0.5;
        if (!hit) { score = 0; break; }
        score += hit;
      }
      if (!score) continue;
      if (ts.length > 1 && title.includes(phrase)) score += 15;
      else if (ts.length > 1 && text.includes(phrase)) score += 6;
      if (e.l === 1) score += 1;
      out.push({e, score, ts});
    }
    out.sort((a, b) => b.score - a.score || (a.e.c < b.e.c ? -1 : a.e.c > b.e.c ? 1 : 0));
    return out.slice(0, 30);
  }

  function snippet(text, ts, width = 180) {
    const low = text.toLowerCase();
    let pos = Math.min(...ts.map(t => low.indexOf(t)).filter(p => p >= 0));
    if (!isFinite(pos)) pos = 0;
    let start = Math.max(0, pos - Math.floor(width / 3));
    if (start) { const sp = text.indexOf(' ', start); if (sp >= 0 && sp < pos) start = sp + 1; }
    let s = esc(text.slice(start, start + width));
    for (const t of [...ts].sort((a, b) => b.length - a.length)) s = s.replace(new RegExp('(' + reEsc(esc(t)) + ')', 'gi'), '\u0001$1\u0002');
    s = s.replace(/\u0001/g, '<mark>').replace(/\u0002/g, '</mark>');
    return (start ? '…' : '') + s + (start + width < text.length ? '…' : '');
  }

  function show(q) {
    hits = search(q);
    cur = hits.length ? 0 : -1;
    if (!q.trim()) { box.hidden = true; box.innerHTML = ''; return; }
    box.hidden = false;
    const head = `<div class="ph"><h2>${hits.length}${hits.length === 30 ? '+' : ''} result${hits.length === 1 ? '' : 's'} for “${esc(q.trim())}”</h2></div>`;
    box.innerHTML = head + (hits.length ? hits.map((h, i) => {
      const e = h.e, href = '/help/' + e.c + (e.a ? '#' + e.a : '');
      return `<a class="help-hit${i === cur ? ' cur' : ''}" href="${href}" data-i="${i}"><b>${esc(e.t)}</b>${e.a ? `<span class="dim"> · ${esc(e.ct)}</span>` : ''}<span class="snip">${snippet(e.x, h.ts)}</span></a>`;
    }).join('') : '<p class="dim">Nothing matches. Try fewer or different words, or browse the chapters below.</p>');
  }

  function move(d) {
    const links = box.querySelectorAll('.help-hit');
    if (!links.length) return;
    links[cur] && links[cur].classList.remove('cur');
    cur = (cur + d + links.length) % links.length;
    links[cur].classList.add('cur');
    links[cur].scrollIntoView({block: 'nearest'});
  }

  let timer;
  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => load().then(() => show(input.value)), 80); });
  input.addEventListener('focus', () => load().catch(() => {}), {once: true});
  input.addEventListener('keydown', ev => {
    if (ev.key === 'ArrowDown') { ev.preventDefault(); move(1); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); move(-1); }
    else if (ev.key === 'Escape') { input.value = ''; show(''); }
  });
  form.addEventListener('submit', ev => {
    const links = box.querySelectorAll('.help-hit');
    if (index && links.length && !box.hidden) { ev.preventDefault(); location.href = links[Math.max(cur, 0)].href; }
  });

  // briefly mark the section a search result (or a link) jumped to
  function flash() {
    const id = decodeURIComponent(location.hash.slice(1));
    const el = id && document.getElementById(id);
    if (!el) return;
    el.classList.add('help-target');
    setTimeout(() => el.classList.remove('help-target'), 2200);
  }
  window.addEventListener('hashchange', flash);
  flash();
})();
