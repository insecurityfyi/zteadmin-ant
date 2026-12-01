// Path map: every path probe's latest run, as a topology (one tree per poller) or on a world map. SVG, no libraries.
(function () {
  const root = document.getElementById("pathmap");
  if (!root) return;
  const NS = "http://www.w3.org/2000/svg";
  const el = (t, a, p) => { const e = document.createElementNS(NS, t); for (const k in a) if (a[k] !== undefined && a[k] !== null) e.setAttribute(k, a[k]); if (p) p.append(e); return e; };
  const txt = (p, a, s) => { const t = el("text", a, p); t.textContent = s; return t; };
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  // Dark NOC look, like the network map, whatever the page theme
  const C = { bg: "#08111c", dot: "#14273a", land: "#10202f", landLine: "#1b3247", border: "#173046", grat: "#0c1824", ink: "#e3edf6",
              mute: "#7f93a6", pill: "#0b1826", pillLine: "#1c3247", up: "#39e58c", warn: "#ffc23d", down: "#ff5a63", off: "#56677a", tun: "#22d3c5" };
  const POLLER_COLORS = ["#22d3c5", "#b07cff", "#ffb547", "#ff7aa8", "#5aa8ff", "#9be15d", "#ff8a5c", "#7fd0e8"];
  const HEALTH = { ok: C.up, limited: C.warn, warn: C.warn, bad: C.down, none: C.off };
  const STATUS = { up: C.up, warn: C.warn, down: C.down, error: C.down, unknown: C.off };
  const STATUS_WORD = { up: "OK", warn: "Degraded", down: "Unreachable", error: "Error", unknown: "Waiting" };
  const asHue = key => { let h = 0; for (const c of key || "") h = (h * 31 + c.charCodeAt(0)) >>> 0; return [212, 160, 32, 280, 350, 190, 100, 250][h % 8]; };
  const netColor = net => net && net.asn ? `hsl(${asHue(net.key)} 75% 64%)` : "#8193a6";
  const hopKey = (p, h) => h.ip || `*${p.key}:${h.n}`;
  const placeName = pl => pl ? [pl.city, pl.country].filter(Boolean).join(", ") || `${pl.lat.toFixed(1)}, ${pl.lon.toFixed(1)}` : "Unknown";
  const HOW = { "geo-file": "Geo-IP (city database)", "geo-online": "Geo-IP (online lookup)", poller: "With the poller (private or unplaced address)",
                previous: "With the hop before it (private or unplaced address)", next: "With the first hop that could be placed",
                anycast: "With the hop before it (anycast address)", override: "Location override (Settings › Geo-IP)" };
  const anycastNote = h => h.anycast ? `${h.anycast.name} anycast: answered by the site nearest this poller, so it is drawn where the path was before it.` +
    (h.anycast.registered ? ` Geo-IP registers the block in ${placeName(h.anycast.registered)}, which is not where it answered.` : "") : "";

  const svg = document.getElementById("pm-svg"), canvas = document.getElementById("pm-canvas"), tip = document.getElementById("pm-tip");
  const q = new URLSearchParams(location.search);
  const S = { view: q.get("view") === "geo" ? "geo" : "topo", sel: q.get("probe") || null, hop: q.has("hop") ? +q.get("hop") : null, data: null, world: null, cam: null };
  try { if (!q.get("view") && localStorage.getItem("pm-view") === "geo") S.view = "geo"; } catch (e) { /* storage blocked */ }

  function save() {
    const u = new URLSearchParams(location.search);
    u.set("view", S.view); if (S.sel) u.set("probe", S.sel); else u.delete("probe");
    if (S.hop != null) u.set("hop", S.hop); else u.delete("hop");
    history.replaceState(null, "", location.pathname + "?" + u);
    try { localStorage.setItem("pm-view", S.view); } catch (e) { /* storage blocked */ }
  }
  const probe = () => S.data.probes.find(p => p.key === S.sel);
  const pollerOf = p => S.data.pollers.find(x => x.id === p.poller);
  const pollerColor = id => POLLER_COLORS[Math.max(0, S.data.pollers.findIndex(x => x.id === id)) % POLLER_COLORS.length];

  async function load() {
    try {
      const r = await fetch(root.dataset.src, { headers: { Accept: "application/json" } });
      if (!r.ok) throw new Error(r.status);
      S.data = await r.json();
    } catch (e) { document.getElementById("pm-stamp").textContent = "Could not load the paths. Retrying in a minute."; return; }
    const ps = S.data.probes;
    if (!ps.find(p => p.key === S.sel)) {
      const worst = ps.slice().sort((a, b) => ({ down: 0, error: 1, warn: 2 }[a.status] ?? 3) - ({ down: 0, error: 1, warn: 2 }[b.status] ?? 3))[0];
      S.sel = worst ? worst.key : null; S.hop = null;
    }
    const p = probe();
    if (p && (S.hop == null || S.hop >= p.hops.length)) S.hop = p.hops.length ? p.hops.length - 1 : null;
    const bad = ps.filter(p => p.status === "down" || p.status === "error").length, warn = ps.filter(p => p.status === "warn").length;
    document.getElementById("pm-stamp").textContent = `${ps.length} path${ps.length === 1 ? "" : "s"} from ${S.data.pollers.length} poller${S.data.pollers.length === 1 ? "" : "s"}` +
      (bad ? ` · ${bad} down` : "") + (warn ? ` · ${warn} degraded` : "") + " · refreshed " + new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    render();
  }
  async function loadWorld() {
    if (S.world) return S.world;
    const r = await fetch(root.dataset.world);
    S.world = await r.json();
    return S.world;
  }

  function render() {
    if (!S.data) return;
    document.querySelectorAll("[data-pm-view]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.pmView === S.view)));
    document.getElementById("pm-geo-tools").hidden = S.view !== "geo";
    tip.hidden = true;
    canvas.classList.toggle("geo", S.view === "geo");
    if (S.view === "geo") loadWorld().then(geo).catch(() => { note("The world map could not be loaded."); });
    else topo();
    side();
    save();
  }
  function note(html) { const n = document.getElementById("pm-note"); n.hidden = !html; n.innerHTML = html || ""; }
  function pill(g, x, y, t, stroke) {
    const w = t.length * 6.3 + 16;
    el("rect", { x: x - w / 2, y: y - 10, width: w, height: 19, rx: 9.5, fill: C.bg, stroke: stroke || C.tun, "stroke-opacity": 0.7 }, g);
    txt(g, { x, y: y + 4, "text-anchor": "middle", class: "pm-t-tun", fill: stroke || C.tun }, t);
  }
  function pollerIcon(g, x, y, color, name, sub) {
    const p = el("g", { transform: `translate(${x},${y})`, class: "pm-poller" }, g);
    el("rect", { x: -14, y: -14, width: 28, height: 28, rx: 6, fill: color }, p);
    el("path", { d: "M-6,-3H6M-6,3H6", stroke: C.bg, "stroke-width": 2.4, "stroke-linecap": "round" }, p);
    if (name) txt(p, { y: 30, "text-anchor": "middle", class: "pm-t-poll" }, name);
    if (sub) txt(p, { y: 43, "text-anchor": "middle", class: "pm-t-sub" }, sub);
    return p;
  }
  // which overlay (tunnel) covers the link into hop i of a probe, if any
  const overlayInto = (p, i) => p.overlays.find(o => o.from < p.hops[i].n && p.hops[i].n <= o.to);
  const ovLabel = o => o.tag + (o.confidence === "confirmed" || o.tag.endsWith("?") ? "" : "?");

  // ------------------------------------------------------------------ topology
  function topo() {
    note("");
    svg.innerHTML = "";
    const D = S.data, rowH = 100, x0 = 130, top = 58;
    const maxH = Math.max(1, ...D.probes.map(p => p.hops.length));
    const colW = Math.max(106, Math.min(132, (canvas.clientWidth - x0 - 190) / maxH));
    let row = 0;
    const trees = [];
    D.pollers.forEach((po, gi) => {
      const ps = D.probes.filter(p => p.poller === po.id);
      if (!ps.length) return;
      const tree = { po, kids: new Map(), rows: [] , first: row, gi };
      ps.forEach(p => {
        let n = tree;
        p.hops.forEach((h, i) => {
          const k = hopKey(p, h);
          if (!n.kids.has(k)) n.kids.set(k, { kids: new Map(), rows: [], hop: h, depth: i, probes: [], parent: n === tree ? null : n });
          n = n.kids.get(k); n.probes.push(p.key); n.rows.push(row);
        });
        p._row = row; p._last = n === tree ? null : n; row++;
      });
      trees.push(tree);
    });
    const gap = rowH * 0.45;
    const W = x0 + maxH * colW + 210, H = top + row * rowH + trees.length * gap + 20;
    svg.setAttribute("width", W); svg.setAttribute("height", H); svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.style.width = W + "px"; svg.style.height = H + "px";
    el("rect", { width: W, height: H, fill: C.bg }, svg);
    const pat = el("pattern", { id: "pm-dots", width: 22, height: 22, patternUnits: "userSpaceOnUse" }, el("defs", {}, svg));
    el("circle", { cx: 1, cy: 1, r: 1, fill: C.dot }, pat);
    el("rect", { width: W, height: H, fill: "url(#pm-dots)" }, svg);
    const gB = el("g", {}, svg), gE = el("g", {}, svg), gN = el("g", {}, svg), gL = el("g", {}, svg);
    const all = [];
    trees.forEach((t, ti) => {
      const off = ti * gap;
      const walk = n => n.kids.forEach(k => { k.x = x0 + k.depth * colW + colW / 2; k.y = top + k.rows[0] * rowH + off; all.push(k); walk(k); });
      walk(t);
      t.y = top + t.first * rowH + off;
    });
    const sel = probe();
    const onSel = n => sel && n.probes.includes(sel.key);
    // network bands: runs of hops in the same network on one row
    const seen = new Set();
    D.probes.forEach(p => {
      const t = trees.find(t => t.po.id === p.poller); if (!t) return;
      let n = t, run = [];
      const flush = () => {
        if (run.length && run[0].hop.net.key) {
          const id = run.map(r => r.x + "," + r.y).join("|");
          if (!seen.has(id)) {
            seen.add(id);
            const net = run[0].hop.net, col = netColor(net), x1 = run[0].x - colW / 2 + 6, x2 = run[run.length - 1].x + colW / 2 - 6, y = run[0].y - 36;
            el("rect", { x: x1, y, width: x2 - x1, height: rowH - 10, rx: 9, fill: col, "fill-opacity": 0.07, stroke: col, "stroke-opacity": 0.35 }, gB);
            const t1 = txt(gB, { x: x1 + 8, y: y + 13, class: "pm-t-as", fill: col }, net.asn ? `AS${net.asn}` : net.name);
            if (net.asn && run.length > 1) txt(gB, { x: x1 + 14 + String(net.asn).length * 7 + 14, y: y + 13, class: "pm-t-asn" }, net.name.slice(0, Math.floor((x2 - x1) / 7) - 8));
            el("title", {}, t1).textContent = net.asn ? `AS${net.asn} ${net.name}${net.prefix ? " · " + net.prefix : ""}` : net.name;
          }
        }
        run = [];
      };
      p.hops.forEach(h => {
        n = n.kids.get(hopKey(p, h));
        const k = n.hop.net.key;
        if (run.length && (run[0].hop.net.key !== k || run[0].y !== n.y || !k)) flush();
        run.push(n);
      });
      flush();
    });
    const tl = [];
    const link = (a, b, n) => {
      const s = onSel(n), mx = (a[0] + b[0]) / 2;
      const ov = n.probes.map(k => overlayInto(D.probes.find(p => p.key === k), n.depth)).find(Boolean);
      const col = n.hop.health === "bad" ? C.down : ov ? C.tun : s ? "#9fb6cc" : "#3a5268";
      el("path", { d: `M${a[0]},${a[1]}C${mx},${a[1]} ${mx},${b[1]} ${b[0]},${b[1]}`, fill: "none", stroke: col, "stroke-width": s ? 2.4 : 1.5,
                   "stroke-dasharray": ov ? "7 5" : !n.hop.ip ? "2 4" : null, opacity: s ? 1 : 0.7 }, gE);
      if (ov) tl.push([b[0] + 14, b[1] + 51, ovLabel(ov)]);
    };
    trees.forEach(t => t.kids.forEach(k => link([58, t.y], [k.x - 14, k.y], k)));
    all.forEach(n => n.kids.forEach(k => link([n.x + 14, n.y], [k.x - 14, k.y], k)));
    const seenTl = new Set();
    tl.forEach(([x, y, t]) => { const id = x + "," + y; if (seenTl.has(id)) return; seenTl.add(id); pill(gL, x, y, t); });
    trees.forEach(t => {
      const pl = t.po.place;
      pollerIcon(gN, 44, t.y, pollerColor(t.po.id), t.po.name, pl ? placeName(pl) : "");
    });
    all.forEach(n => {
      const h = n.hop, s = onSel(n);
      const g = el("g", { class: "pm-hop", transform: `translate(${n.x},${n.y})`, opacity: s ? 1 : 0.62, tabindex: 0, role: "button",
                          "aria-label": `Hop ${n.depth + 1} ${h.ip || "no reply"}` }, gN);
      const isSel = s && S.hop === n.depth && hopKey(sel, sel.hops[n.depth] || {}) === hopKey(sel, h);
      if (isSel) el("circle", { r: 19, fill: "none", stroke: "#fff", "stroke-opacity": 0.85, "stroke-width": 1.5 }, g);
      el("circle", { r: 13, fill: C.bg, stroke: HEALTH[h.health], "stroke-width": 2.4, "stroke-dasharray": h.health === "none" ? "2 2.5" : h.health === "limited" ? "4 2.5" : null }, g);
      txt(g, { y: 4, "text-anchor": "middle", class: "pm-t-num" }, n.depth + 1);
      txt(g, { y: 29, "text-anchor": "middle", class: "pm-t-ip" }, h.ip || "* * *");
      if (h.ip) txt(g, { y: 41, "text-anchor": "middle", class: "pm-t-sub" }, h.avg == null ? "no reply" : `${h.avg.toFixed(1)} ms · ${h.loss ? h.loss.toFixed(0) + "% loss" : "±" + (h.stdev ?? 0).toFixed(1)}`);
      if (n.probes.length > 1) { el("circle", { cx: 11, cy: -11, r: 7.5, fill: "#1c3247", stroke: C.bg }, g); txt(g, { x: 11, y: -8, "text-anchor": "middle", class: "pm-t-badge" }, n.probes.length); }
      el("title", {}, g).textContent = `${h.ip || "No reply"}${h.net.asn ? ` · AS${h.net.asn} ${h.net.name}` : h.ip ? " · " + h.net.name : ""}${n.probes.length > 1 ? ` · on ${n.probes.length} paths` : ""}`;
      const pick = () => { if (!s) S.sel = n.probes[0]; S.hop = n.depth; render(); };
      g.addEventListener("click", pick); g.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    });
    D.probes.forEach(p => {
      const last = p._last;
      const x = last ? last.x + colW / 2 + 14 : x0 + 14, y = last ? last.y : top + p._row * rowH;
      const g = el("g", { transform: `translate(${x},${y})`, opacity: sel && sel.key === p.key ? 1 : 0.78, class: "pm-tgt" }, gN);
      el("circle", { cx: 0, cy: -5, r: 4, fill: STATUS[p.status] }, g);
      txt(g, { x: 10, y: -1, class: "pm-t-tgt" }, p.name);
      txt(g, { x: 10, y: 13, class: "pm-t-sub" }, p.hops.length ? `${p.avg != null ? p.avg.toFixed(1) + " ms" : "no reply"} · ${p.loss != null ? p.loss.toFixed(0) : "–"}% loss` : (p.error || "no result yet").slice(0, 40));
      g.addEventListener("click", () => { S.sel = p.key; S.hop = p.hops.length ? p.hops.length - 1 : null; render(); });
    });
    legend(false);
  }

  // ------------------------------------------------------------------ geographic
  const R = Math.PI / 180;
  const merc = (lon, lat) => [lon * R, -Math.log(Math.tan(Math.PI / 4 + Math.max(-85, Math.min(85, lat)) * R / 2))];
  function geo() {
    const D = S.data, W = canvas.clientWidth, H = canvas.clientHeight;
    svg.innerHTML = ""; svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("width", W); svg.setAttribute("height", H);
    svg.style.width = "100%"; svg.style.height = "100%";
    // cities: hops (and pollers) grouped by place
    const cityOf = pl => pl.city ? `${pl.city}|${pl.country || ""}` : `${pl.lat.toFixed(1)},${pl.lon.toFixed(1)}`;
    const cities = new Map();
    const city = pl => { const k = cityOf(pl); if (!cities.has(k)) cities.set(k, { key: k, pl, hops: new Map(), pollers: [] }); return cities.get(k); };
    D.pollers.forEach(po => { if (po.place) city(po.place).pollers.push(po); });
    D.probes.forEach(p => p.hops.forEach(h => { if (!h.place) return; const c = city(h.place), k = hopKey(p, h); if (!c.hops.has(k)) c.hops.set(k, { h, k, probes: new Set() }); c.hops.get(k).probes.add(p.key); }));
    if (!cities.size) {
      el("rect", { width: W, height: H, fill: C.bg }, svg);
      note(`No hop could be placed on the map yet. Add a city database under <a href="/settings#geoip">Settings › Geo-IP</a>, or turn on online lookups there.`);
      legend(true); return;
    }
    const pts = [...cities.values()].map(c => merc(c.pl.lon, c.pl.lat));
    if (!S.cam) S.cam = fit(pts, W, H);
    const cam = S.cam, k = cam.k;
    const proj = (lon, lat) => { const [x, y] = merc(lon, lat); return [W / 2 + (x - cam.x) * k, H / 2 + (y - cam.y) * k]; };
    el("rect", { width: W, height: H, fill: C.bg }, svg);
    drawWorld(proj, W, H, k);
    const sel = probe();
    // a city opens into separate hops when it has room, otherwise it is one bubble
    const list = [...cities.values()];
    list.forEach(c => { c.xy = proj(c.pl.lon, c.pl.lat); c.r = Math.max(32, c.hops.size * 30 / (2 * Math.PI)); });
    list.forEach(c => { c.fan = c.hops.size > 0 && list.every(o => o === c || Math.hypot(o.xy[0] - c.xy[0], o.xy[1] - c.xy[1]) > c.r + o.r + 34); c.br = 9 + Math.sqrt(c.hops.size) * 3.2; });
    const pos = new Map();
    list.forEach(c => {
      const hs = [...c.hops.values()].sort((a, b) => (a.h.net.key || "~").localeCompare(b.h.net.key || "~") || (a.h.n - b.h.n));
      hs.forEach((o, i) => { const a = -Math.PI / 2 + (i / hs.length) * 2 * Math.PI; pos.set(c.key + "#" + o.k, c.fan ? [c.xy[0] + c.r * Math.cos(a), c.xy[1] + c.r * Math.sin(a)] : c.xy); });
    });
    const where = (p, h) => h.place ? pos.get(cityOf(h.place) + "#" + hopKey(p, h)) : null;
    // pollers sit up and to the left of their city, clear of its hops
    const ppos = new Map();
    list.forEach(c => c.pollers.forEach((po, j) => {
      const off = c.hops.size ? (c.fan ? c.r + 30 : c.br + 26) : 0;
      ppos.set(po.id, [c.xy[0] - off * 0.8 - j * 36, c.xy[1] - off * 0.75, c]);
    }));
    const gF = el("g", {}, svg), gL = el("g", {}, svg), gN = el("g", {}, svg), gT = el("g", {}, svg);
    list.forEach(c => { if (c.fan) el("circle", { cx: c.xy[0], cy: c.xy[1], r: c.r + 17, fill: "#0d1b2a", "fill-opacity": 0.55, stroke: C.pillLine, "stroke-dasharray": "2 4" }, gF); });
    const curve = (a, b, bend) => {
      const dx = b[0] - a[0], dy = b[1] - a[1];
      const mx = (a[0] + b[0]) / 2 - dy * bend, my = (a[1] + b[1]) / 2 + dx * bend;
      return { d: `M${a[0]},${a[1]}Q${mx},${my} ${b[0]},${b[1]}`, mid: [(a[0] + 2 * mx + b[0]) / 4, (a[1] + 2 * my + b[1]) / 4] };
    };
    const order = D.probes.slice().sort((a, b) => (a === sel) - (b === sel));
    order.forEach((p, pi) => {
      const s = p === sel, po = pollerOf(p), pc = pollerColor(p.poller);
      const pp = po && ppos.get(po.id);
      let prev = pp ? (pp[2].fan ? [pp[0], pp[1]] : pp[2].xy) : null, prevAvg = 0;
      p.hops.forEach((h, i) => {
        const cur = where(p, h);
        if (!cur) return;
        if (prev && Math.hypot(cur[0] - prev[0], cur[1] - prev[1]) > 0.5) {
          const cv = curve(prev, cur, 0.1 + (s ? 0 : (pi % 4) * 0.03));
          const ov = overlayInto(p, i);
          const col = s ? (h.health === "bad" ? C.down : ov ? C.tun : pc) : pc;
          if (s) el("path", { d: cv.d, fill: "none", stroke: col, "stroke-width": 9, "stroke-opacity": 0.16 }, gL);
          el("path", { d: cv.d, fill: "none", stroke: col, "stroke-width": s ? 2.6 : 1.4, "stroke-opacity": s ? 1 : 0.32, "stroke-linecap": "round",
                       "stroke-dasharray": ov ? "7 5" : !h.ip ? "2 4" : null }, gL);
          if (s && h.avg != null && h.avg - prevAvg >= 2 && Math.hypot(cur[0] - prev[0], cur[1] - prev[1]) > 70) {
            const t = `+${Math.round(h.avg - prevAvg)} ms`;
            el("rect", { x: cv.mid[0] - t.length * 3.3 - 6, y: cv.mid[1] - 9, width: t.length * 6.6 + 12, height: 17, rx: 8.5, fill: C.pill, stroke: C.pillLine }, gT);
            txt(gT, { x: cv.mid[0], y: cv.mid[1] + 3.5, "text-anchor": "middle", class: "pm-t-ms" }, t);
          }
          if (s && ov && Math.hypot(cur[0] - prev[0], cur[1] - prev[1]) > 50) pill(gT, cv.mid[0], cv.mid[1] - 22, ovLabel(ov));
        }
        prev = cur; if (h.avg != null) prevAvg = h.avg;
      });
    });
    const selIdx = new Map(sel ? sel.hops.map((h, i) => [hopKey(sel, h), i]) : []);
    list.forEach(c => {
      if (c.fan) {
        c.hops.forEach(o => {
          const [x, y] = pos.get(c.key + "#" + o.k), h = o.h, i = selIdx.get(o.k), on = i !== undefined && sel.hops[i].place && cityOf(sel.hops[i].place) === c.key;
          const g = el("g", { class: "pm-hop", transform: `translate(${x},${y})`, tabindex: 0, role: "button", "aria-label": `${h.ip || "No reply"}, ${placeName(c.pl)}` }, gN);
          if (on && i === S.hop) el("circle", { r: 16, fill: "none", stroke: "#fff", "stroke-opacity": 0.85, "stroke-width": 1.5 }, g);
          el("circle", { r: on ? 10.5 : 7.5, fill: C.bg, stroke: HEALTH[h.health], "stroke-width": on ? 2.6 : 1.8, opacity: on ? 1 : 0.6,
                         "stroke-dasharray": h.health === "none" ? "2 2.5" : h.health === "limited" ? "3 2" : null }, g);
          if (on) txt(g, { y: 3.8, "text-anchor": "middle", class: "pm-t-num" }, i + 1);
          if (o.probes.size > 1) { el("circle", { cx: 8.5, cy: -8.5, r: 6.5, fill: "#1c3247" }, g); txt(g, { x: 8.5, y: -5.9, "text-anchor": "middle", class: "pm-t-badge" }, o.probes.size); }
          el("title", {}, g).textContent = `${h.ip || "No reply"}${h.net.asn ? ` · AS${h.net.asn} ${h.net.name}` : h.ip ? " · " + h.net.name : ""} · ${placeName(c.pl)}`;
          const pick = () => { const key = on ? sel.key : [...o.probes][0]; const p = D.probes.find(z => z.key === key); S.sel = key; S.hop = p.hops.findIndex(z => hopKey(p, z) === o.k); render(); };
          g.addEventListener("click", pick); g.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
        });
      } else if (c.hops.size) {
        const hs = [...c.hops.values()].map(o => o.h), worst = hs.some(h => h.health === "bad") ? C.down : hs.some(h => h.health === "warn" || h.health === "limited") ? C.warn : C.up;
        const on = sel && sel.hops.some(h => h.place && cityOf(h.place) === c.key);
        const g = el("g", { class: "pm-hop", transform: `translate(${c.xy[0]},${c.xy[1]})`, role: "button", tabindex: 0, "aria-label": `${placeName(c.pl)}: ${c.hops.size} hops` }, gN);
        el("circle", { r: c.br + 5, fill: worst, "fill-opacity": 0.1 }, g);
        el("circle", { r: c.br, fill: C.pill, stroke: worst, "stroke-width": on ? 2.6 : 1.6 }, g);
        txt(g, { y: 4, "text-anchor": "middle", class: "pm-t-cnt" }, c.hops.size);
        el("title", {}, g).textContent = `${placeName(c.pl)}: ${c.hops.size} hop${c.hops.size === 1 ? "" : "s"}. Click to zoom in.`;
        const zoom = () => zoomAt(c.xy[0], c.xy[1], 2.6);
        g.addEventListener("click", zoom); g.addEventListener("keydown", e => { if (e.key === "Enter") zoom(); });
      }
    });
    // labels and pollers: each city label goes below its bubble unless that hits another label or bubble
    const boxes = list.filter(c => c.hops.size).map(c => { const r = c.fan ? c.r + 17 : c.br + 5; return [c.xy[0] - r, c.xy[1] - r, c.xy[0] + r, c.xy[1] + r]; });
    const hits = b => boxes.some(o => b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1]);
    list.slice().sort((a, b) => b.hops.size - a.hops.size).forEach(c => {
      if (!c.hops.size) return;
      const [x, y] = c.xy, r = c.fan ? c.r + 21 : c.br + 7, name = c.pl.city || placeName(c.pl), sub = c.fan ? "" : `${c.hops.size} hop${c.hops.size === 1 ? "" : "s"}`;
      const w = Math.max(name.length * 6.8, sub.length * 5.6) + 6, hgt = sub ? 28 : 16;
      const tries = [["middle", x, y + r + 12], ["start", x + r - 2, y - 2], ["end", x - r + 2, y - 2], ["middle", x, y - r - (sub ? 18 : 5)]];
      const box = ([a, tx, ty]) => { const x0 = a === "middle" ? tx - w / 2 : a === "start" ? tx : tx - w; return [x0, ty - 12, x0 + w, ty - 12 + hgt]; };
      const pick = tries.find(t => !hits(box(t))) || tries[0];
      boxes.push(box(pick));
      txt(gT, { x: pick[1], y: pick[2], "text-anchor": pick[0], class: "pm-t-city" }, name);
      if (sub) txt(gT, { x: pick[1], y: pick[2] + 13, "text-anchor": pick[0], class: "pm-t-sub" }, sub);
    });
    list.forEach(c => {
      const [x, y] = c.xy;
      c.pollers.forEach(po => {
        const [px, py] = ppos.get(po.id);
        if (!c.fan && c.hops.size) el("line", { x1: x, y1: y, x2: px, y2: py, stroke: pollerColor(po.id), "stroke-opacity": 0.6, "stroke-dasharray": "3 3" }, gT);
        const ic = pollerIcon(gT, px, py, pollerColor(po.id), "", "");
        txt(ic, { y: -20, "text-anchor": "middle", class: "pm-t-poll" }, po.name);
        el("title", {}, ic).textContent = `${po.name} · ${placeName(po.place)}${po.how === "first hop" ? " (placed at its first hop: its own address could not be located)" : ""}`;
      });
    });
    // the selected hop's card, pinned next to it when its city is open
    const h = sel && S.hop != null ? sel.hops[S.hop] : null;
    if (h && h.place) {
      const c = cities.get(cityOf(h.place)), p = where(sel, h);
      if (c && c.fan && p) showTip(sel, S.hop, p, c.xy, W, H);
    }
    const unplaced = D.geo.unplaced;
    note(unplaced && !D.geo.file && !D.geo.online ? `No hop could be placed by geo-IP, so each path sits at its poller. Add a city database under <a href="/settings#geoip">Settings › Geo-IP</a>.` : "");
    legend(true);
  }

  function fit(pts, W, H) {
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    pts.forEach(([x, y]) => { x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y); });
    const span = 18 * R;                                      // never closer than about 18 degrees across
    const w = Math.max(x1 - x0, span), h = Math.max(y1 - y0, span * 0.55);
    return { x: (x0 + x1) / 2, y: (y0 + y1) / 2, k: Math.min((W - 160) / w, (H - 140) / h) };
  }
  function drawWorld(proj, W, H, k) {
    const w = S.world, sc = w.scale, g = el("g", {}, svg);
    let d = "";
    for (let lon = -180; lon <= 180; lon += 10) { let s = ""; for (let lat = -80; lat <= 80; lat += 5) { const [x, y] = proj(lon, lat); s += (s ? "L" : "M") + x.toFixed(1) + "," + y.toFixed(1); } d += s; }
    for (let lat = -80; lat <= 80; lat += 10) { const [xa, y] = proj(-180, lat), [xb] = proj(180, lat); d += `M${xa.toFixed(1)},${y.toFixed(1)}H${xb.toFixed(1)}`; }
    el("path", { d, fill: "none", stroke: C.grat, "stroke-width": 1 }, g);
    const ring = r => { let s = "", px = null, py = null; for (let i = 0; i < r.length; i += 2) { const [x, y] = proj(r[i] / sc, r[i + 1] / sc);
      if (px !== null && Math.abs(x - px) < 0.6 && Math.abs(y - py) < 0.6 && i + 2 < r.length) continue; s += (s ? "L" : "M") + x.toFixed(1) + "," + y.toFixed(1); px = x; py = y; } return s; };
    const inView = r => { for (let i = 0; i < r.length; i += 16) { const [x, y] = proj(r[i] / sc, r[i + 1] / sc); if (x > -W && x < 2 * W && y > -H && y < 2 * H) return true; } return false; };
    el("path", { d: w.land.filter(inView).map(r => ring(r) + "Z").join(""), fill: C.land, stroke: C.landLine, "stroke-width": 0.8, "fill-rule": "evenodd" }, g);
    if (k > 260) el("path", { d: w.borders.filter(inView).map(ring).join(""), fill: "none", stroke: C.border, "stroke-width": 0.7 }, g);
  }
  function showTip(p, i, xy, center, W, H) {
    const h = p.hops[i], net = h.net;
    tip.innerHTML = `<div class="pm-tip-h"><span class="pm-hn" style="border-color:${HEALTH[h.health]}">${i + 1}</span><b class="mono">${esc(h.ip || "* * *")}</b></div>
      <div style="color:${netColor(net)}">${net.asn ? `<b>AS${net.asn}</b> ` : ""}${esc(net.name)}</div>
      <div class="pm-tip-m">${esc(placeName(h.place))}${h.anycast ? ` · anycast (${esc(h.anycast.name)})` : ""}</div>
      ${h.ip ? `<div class="pm-tip-s"><b>${h.avg != null ? h.avg.toFixed(1) + " ms" : "no reply"}</b> · ±${(h.stdev ?? 0).toFixed(1)} · <span style="color:${HEALTH[h.health]}">${(h.loss ?? 0).toFixed(0)}% loss${h.health === "limited" ? " (rate-limited)" : h.health === "bad" ? " (reaches the target)" : ""}</span></div>` : `<div class="pm-tip-s">No reply from this hop</div>`}`;
    tip.hidden = false;
    const left = xy[0] < center[0] ? xy[0] - 290 : xy[0] + 40, top = xy[1] + 34;
    tip.style.left = Math.max(8, Math.min(left, W - 270)) + "px"; tip.style.top = Math.max(8, Math.min(top, H - 120)) + "px";
  }
  function zoomAt(x, y, f) {
    const W = canvas.clientWidth, H = canvas.clientHeight, cam = S.cam;
    const mx = cam.x + (x - W / 2) / cam.k, my = cam.y + (y - H / 2) / cam.k;
    const k = Math.max(60, Math.min(20000, cam.k * f));
    S.cam = { x: mx - (x - W / 2) / k, y: my - (y - H / 2) / k, k };
    render();
  }

  function legend(geoView) {
    const lg = document.getElementById("pm-legend");
    const pollers = geoView ? S.data.pollers.map(po => `<span><i class="pm-sq" style="background:${pollerColor(po.id)}"></i>${esc(po.name)}</span>`).join("") : "";
    lg.innerHTML = pollers + `<span><i class="pm-ring" style="border-color:${C.up}"></i>No loss</span><span><i class="pm-ring dash" style="border-color:${C.warn}"></i>Loss at this hop only</span>` +
      `<span><i class="pm-ring" style="border-color:${C.down}"></i>Loss that reaches the target</span><span><i class="pm-ring dash" style="border-color:${C.off}"></i>No reply</span>` +
      `<span><i class="pm-ln" style="border-color:${C.tun}"></i>Tunnel / overlay (? = inferred)</span><span><i class="pm-bd">3</i>Paths sharing a hop</span>` +
      (geoView ? `<span><i class="pm-ring" style="border-color:${C.up};width:15px;height:15px;font-size:8px">5</i>Hops in a city: click to zoom in</span>` : `<span>Shaded boxes are networks (AS)</span>`) +
      (geoView && S.data.geo.file ? `<span class="pm-attr">IP geolocation by <a href="https://db-ip.com" rel="noopener">DB-IP</a> or your city database</span>` : "");
  }

  // ------------------------------------------------------------------ side panel
  function side() {
    const D = S.data, list = document.getElementById("pm-list");
    if (!D.probes.length) { list.innerHTML = `<p class="dim">No probe has run from this poller yet.</p>`; return; }
    list.innerHTML = D.pollers.map(po => `<div class="pm-pg"><i class="pm-sq" style="background:${pollerColor(po.id)}"></i>${esc(po.name)}${po.place ? ` <span class="dim">· ${esc(placeName(po.place))}</span>` : ""}</div>` +
      D.probes.filter(p => p.poller === po.id).map(p => `<button type="button" class="pm-pr${p.key === S.sel ? " on" : ""}" data-key="${esc(p.key)}">
        <i class="pm-dot" style="background:${STATUS[p.status]}" title="${STATUS_WORD[p.status]}"></i>
        <span class="pm-pn">${esc(p.name)}${p.enabled ? "" : ` <span class="tag">paused</span>`}<small class="mono">${esc(p.target)}</small></span>
        ${p.overlays.slice(0, 1).map(o => `<span class="ovtag ov-${o.confidence}">${esc(ovLabel(o).split(" · ")[0])}</span>`).join("")}
        <span class="pm-num">${p.avg != null ? p.avg.toFixed(1) + " ms" : "–"}<small${p.loss ? ` class="${p.loss >= 100 ? "bad" : "wa"}"` : ""}>${p.loss != null ? p.loss.toFixed(0) + "% loss" : esc(STATUS_WORD[p.status])}</small></span></button>`).join("")).join("");
    list.querySelectorAll(".pm-pr").forEach(b => b.addEventListener("click", () => { S.sel = b.dataset.key; const p = probe(); S.hop = p.hops.length ? p.hops.length - 1 : null; render(); }));
    const p = probe(), hb = document.getElementById("pm-hops"), hc = document.getElementById("pm-hop");
    if (!p) { hb.hidden = hc.hidden = true; return; }
    const po = pollerOf(p);
    hb.hidden = false;
    hb.innerHTML = `<div class="ph"><h2>${esc(p.name)} <span class="sub">from ${esc(po ? po.name : "poller")}</span></h2><a class="sub" href="/probes/${p.id}?poller=${p.poller}">Open probe</a></div>` +
      p.overlays.map(o => `<div class="pm-ov"><span class="ovtag ov-${o.confidence}">${esc(ovLabel(o))}</span> hop ${o.from} → hop ${o.to} · ${esc(o.confidence)}${p.pmtu ? ` · path MTU ${p.pmtu}` : ""}<div class="dim">${esc(o.why)}</div></div>`).join("") +
      (p.failed ? `<div class="flash warn" style="margin:0 0 8px">The last run failed: ${esc(p.error || "no result")}. Showing the last good run.</div>` : "") +
      (p.hops.length ? `<div class="scroll"><table class="pm-table"><thead><tr><th>#</th><th>Address</th><th>Network</th><th>Where</th><th class="n">Loss</th><th class="n">Avg</th></tr></thead><tbody>` +
      p.hops.map((h, i) => `<tr class="click${i === S.hop ? " on" : ""}" data-i="${i}"><td><span class="pm-hn${h.health === "none" || h.health === "limited" ? " dash" : ""}" style="border-color:${HEALTH[h.health]}">${i + 1}</span></td>
        <td class="mono">${esc(h.ip || "* * *")}</td><td>${h.net.asn ? `<b style="color:${netColor(h.net)}">AS${h.net.asn}</b>` : `<span class="dim">${esc(h.ip ? h.net.name.replace("Carrier-grade NAT", "CGNAT").replace(" network", "") : "")}</span>`}</td>
        <td class="dim">${h.place ? esc(h.place.city || h.place.country || "") : "–"}${h.anycast ? ` <span class="tag" title="${esc(anycastNote(h))}">anycast</span>` : ""}</td>
        <td class="n${h.health === "bad" ? " bad" : h.loss ? " wa" : ""}">${h.ip ? (h.loss ?? 0).toFixed(0) + "%" : "–"}</td><td class="n">${h.avg != null ? h.avg.toFixed(1) : "–"}</td></tr>`).join("") + `</tbody></table></div>` : `<p class="dim">No successful run yet.</p>`);
    hb.querySelectorAll("tr[data-i]").forEach(r => r.addEventListener("click", () => { S.hop = +r.dataset.i; render(); }));
    const h = S.hop != null ? p.hops[S.hop] : null;
    hc.hidden = !h;
    if (!h) return;
    const shared = h.ip ? D.probes.filter(x => x.key !== p.key && x.hops.some(z => z.ip === h.ip)) : [];
    const stat = (k, v, cls) => `<div class="pm-st"><span>${k}</span><b${cls ? ` class="${cls}"` : ""}>${v}</b></div>`;
    const f = v => v == null ? "–" : (+v).toFixed(1);
    hc.innerHTML = `<div class="pm-hh"><span class="pm-hn big${h.health === "none" || h.health === "limited" ? " dash" : ""}" style="border-color:${HEALTH[h.health]}">${S.hop + 1}</span><div><b class="mono">${esc(h.ip || "* * *")}</b>
        <div class="dim">${h.net.asn ? `<b style="color:${netColor(h.net)}">AS${h.net.asn}</b> ${esc(h.net.prefix || "")} · ` : ""}${esc(h.net.name)}</div></div></div>
      <dl class="kv"><dt>Location</dt><dd>${esc(placeName(h.place))}</dd><dt>Placed by</dt><dd>${esc(HOW[h.how] || "Not placed")}</dd>${h.anycast ? `<dt>Anycast</dt><dd>${esc(h.anycast.name)}${h.anycast.registered ? ` <span class="dim">(registered in ${esc(placeName(h.anycast.registered))})</span>` : ""}</dd>` : ""}</dl>` +
      (h.anycast ? `<p class="dim" style="margin:0 0 8px">${esc(anycastNote(h))} <a href="/settings#geoip">Override</a></p>` : "") +
      (h.ip ? `<div class="pm-stats">${stat("Loss", (h.loss ?? 0).toFixed(0) + "%", h.health === "bad" ? "bad" : h.loss ? "wa" : "")}${stat("Sent", h.sent ?? "–")}${stat("Last", f(h.last))}${stat("Avg", f(h.avg))}${stat("Best", f(h.best))}${stat("Worst", f(h.worst))}${stat("StDev", f(h.stdev))}${stat("Jitter", f(h.jitter))}</div>` +
        (h.health === "limited" ? `<p class="pm-note-s wa">Loss at this hop only: the router rate-limits replies to traceroute. Later hops are clean, so traffic is fine.</p>` :
         h.health === "bad" ? `<p class="pm-note-s bad">Loss starts here and carries on to the target.</p>` : "") +
        (h.delta != null && h.delta >= 5 ? `<p class="dim" style="margin:8px 0 0">Adds ${h.delta.toFixed(1)} ms over the hop before it.</p>` : "")
        : `<p class="dim">This hop didn't reply to any of the ${h.sent || ""} packets. Routers often drop traceroute replies; it only matters if the hops after it lose packets too.</p>`) +
      (shared.length ? `<p style="margin:10px 0 0"><span class="dim">Also on:</span> ${shared.map(x => `<a href="#" data-key="${esc(x.key)}">${esc(x.name)}</a> <span class="dim">(${esc((pollerOf(x) || {}).name || "")})</span>`).join(", ")}</p>` : "");
    hc.querySelectorAll("a[data-key]").forEach(a => a.addEventListener("click", e => { e.preventDefault(); S.sel = a.dataset.key; const x = probe(); S.hop = x.hops.findIndex(z => z.ip === h.ip); render(); }));
  }

  // ------------------------------------------------------------------ interaction
  document.querySelectorAll("[data-pm-view]").forEach(b => b.addEventListener("click", () => { S.view = b.dataset.pmView; render(); }));
  document.getElementById("pm-fit").addEventListener("click", () => { S.cam = null; render(); });
  document.getElementById("pm-fit-sel").addEventListener("click", () => {
    const p = S.data && probe(); if (!p) return;
    const po = pollerOf(p), pls = p.hops.map(h => h.place).concat(po && po.place ? [po.place] : []).filter(Boolean);
    if (!pls.length) return;
    S.cam = fit(pls.map(pl => merc(pl.lon, pl.lat)), canvas.clientWidth, canvas.clientHeight);
    S.cam.k *= 0.8;                                              // leave room for the open cities around the edges
    render();
  });
  document.getElementById("pm-in").addEventListener("click", () => zoomAt(canvas.clientWidth / 2, canvas.clientHeight / 2, 1.6));
  document.getElementById("pm-out").addEventListener("click", () => zoomAt(canvas.clientWidth / 2, canvas.clientHeight / 2, 1 / 1.6));
  canvas.addEventListener("wheel", e => {
    if (S.view !== "geo" || !S.cam) return;
    e.preventDefault();
    const r = canvas.getBoundingClientRect();
    zoomAt(e.clientX - r.left, e.clientY - r.top, e.deltaY < 0 ? 1.25 : 0.8);
  }, { passive: false });
  let drag = null;
  canvas.addEventListener("pointerdown", e => { if (S.view === "geo" && S.cam && !e.target.closest(".pm-hop")) { drag = { x: e.clientX, y: e.clientY, cam: { ...S.cam }, moved: false }; canvas.setPointerCapture(e.pointerId); } });
  canvas.addEventListener("pointermove", e => {
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!drag.moved && Math.hypot(dx, dy) < 4) return;
    drag.moved = true;
    S.cam = { x: drag.cam.x - dx / drag.cam.k, y: drag.cam.y - dy / drag.cam.k, k: drag.cam.k };
    if (!drag.raf) drag.raf = requestAnimationFrame(() => { if (drag) drag.raf = 0; render(); });
  });
  const end = () => { drag = null; };
  canvas.addEventListener("pointerup", end); canvas.addEventListener("pointercancel", end);
  let rz; addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(render, 150); });
  load();
  setInterval(() => { if (!document.hidden) load(); }, 60000);
})();
