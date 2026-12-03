// Network map: a small force-directed layout drawn in SVG. No libraries.
(function () {
  const NS = "http://www.w3.org/2000/svg";
  const el = (t, a, parent) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); if (parent) parent.append(e); return e; };
  const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  const STATUS = { up: "--up", warn: "--warn", down: "--down", external: "--off", unknown: "--off", off: "--off" };
  // Dark NOC look: the map is always drawn on a dark wall-screen background, whatever the page theme.
  const NOC = { bg: "#08111c", dot: "#14273a", panel: "#0d1b2a", ink: "#e3edf6", mute: "#7f93a6", pill: "#0b1826", pillLine: "#1c3247",
                up: "#39e58c", warn: "#ffc23d", down: "#ff5a63", off: "#56677a", idle: "#2a3d50", wanLine: "#1e6f99", wanInk: "#bfe9ff" };
  const RING = { up: NOC.up, warn: NOC.warn, down: NOC.down, external: NOC.off, unknown: NOC.off, off: NOC.off };
  const ROLE = { Router: "#2f6fde", Firewall: "#d9483b", Switch: "#139a8c", Wireless: "#7c4dd8", Hypervisor: "#e07b16", NAS: "#3d8b3d",
                 Storage: "#3d8b3d", Server: "#56677a", Zscaler: "#2368f5" };
  const ISP_RING = { fiber: ["#4c9bff", "#8dc0ff"], cable: ["#22d3c5", "#5ff0e3"], satellite: ["#8f7cff", "#b6a9ff"],
                     cellular: ["#ff9d4c", "#ffc08d"], globe: ["#4cc3ff", "#a6e3ff"], zscaler: ["#2368f5", "#7aa5ff"] };
  // Zscaler's mark (static/brand/zscaler-mark.svg, 32 px box), for ISP boxes named Zscaler and devices typed Zscaler
  const ZS_BLUE = "#2368f5";
  const ZS_MARK = "M28.3951 16.2228C28.7993 18.6396 26.6553 20.0017 24.4841 20.1587C23.1021 22.9404 18.2336 24.8188 14.0076 22.7956C12.2011 23.0631 11.2109 22.6209 10.4465 21.7773C11.9911 19.8315 16.6665 16.3289 22.3784 18.1366C25.4268 19.1018 26.2172 16.8342 25.4528 15.984C22.576 12.7844 16.0816 15.6645 15.8468 15.9044C18.3985 12.0823 27.5246 11.0099 28.3951 16.2228ZM19.6483 11.8303C19.6641 11.8247 17.5743 11.1028 14.6511 12.3388C14.5335 12.2961 14.4181 12.2474 14.3056 12.1929C17.117 10.3643 19.5817 9.58812 21.6885 9.88995C20.4127 8.45157 14.2819 7.39462 10.7694 10.8408C6.42709 10.0038 3.38993 13.607 3.56267 16.8972C3.73542 20.1875 7.40146 22.2361 9.49022 21.6811C9.54042 21.6745 9.59131 21.6745 9.64151 21.6811C10.1044 19.5064 11.9945 14.4472 19.6483 11.8303Z";
  const zsMark = (parent, scale) => el("path", { d: ZS_MARK, fill: ZS_BLUE, transform: `scale(${scale}) translate(-16,-16.6)` }, parent);
  // the cloud drawn inside every ISP box, about 32 x 22, centred on 0,0
  const CLOUD = "M-11,10H11A7,7 0 0 0 12.5,-3.8A9.5,9.5 0 0 0 -5,-7A7,7 0 0 0 -12.5,0.5A5,5 0 0 0 -11,10Z";
  // Network-diagram style symbols, drawn here (no stencil artwork): line art in a 24 px box centred on 0,0.
  // Each is a list of [tag, attrs]; "fill" marks solid parts, everything else is stroked in the status colour.
  const P = d => ["path", { d }];
  const arrow = (x1, y1, x2, y2) => { const a = Math.atan2(y2 - y1, x2 - x1), h = 3.2;
    return P(`M${x1},${y1}L${x2},${y2}M${x2 - h * Math.cos(a - 0.6)},${y2 - h * Math.sin(a - 0.6)}L${x2},${y2}L${x2 - h * Math.cos(a + 0.6)},${y2 - h * Math.sin(a + 0.6)}`); };
  const GLYPH = {
    // router: a disc with arrows in and out on both axes
    Router: [["ellipse", { cx: 0, cy: 0, rx: 11, ry: 11 }], arrow(-8.5, -2.5, -2, -2.5), arrow(8.5, 2.5, 2, 2.5), arrow(2.5, -8.5, 2.5, -2), arrow(-2.5, 8.5, -2.5, 2)],
    // switch: a box with arrows running both ways
    Switch: [["rect", { x: -11, y: -8, width: 22, height: 16, rx: 2 }], arrow(-7, -3, 7, -3), arrow(7, 3, -7, 3)],
    // firewall: a brick wall
    // firewall: a shield
    Firewall: [P("M0,-11L9.5,-7V0c0,6 -4.5,9.5 -9.5,11c-5,-1.5 -9.5,-5 -9.5,-11V-7Z"), P("M-4.5,0l3,3L5,-3.5")],
    // wireless access point: a puck sending waves
    Wireless: [P("M-8,-1.5a11.3,11.3 0 0 1 16,0"), P("M-4.6,2a6.5,6.5 0 0 1 9.2,0"), ["circle", { cx: 0, cy: 6, r: 1.8, fill: 1 }], P("M-12.5,-5a17,17 0 0 1 25,0")],
    // server: a tower with drive bays
    Server: [["rect", { x: -6.5, y: -11, width: 13, height: 22, rx: 1.5 }], P("M-3.5,-6.5H3.5M-3.5,-3H3.5M-3.5,0.5H3.5"), ["circle", { cx: 0, cy: 6.5, r: 1.3, fill: 1 }]],
    // hypervisor: a host carrying guest boxes
    Hypervisor: [["rect", { x: -11, y: 5, width: 22, height: 5, rx: 1 }], ["rect", { x: -10, y: -9, width: 5.5, height: 11, rx: 1 }],
                 ["rect", { x: -2.75, y: -9, width: 5.5, height: 11, rx: 1 }], ["rect", { x: 4.5, y: -9, width: 5.5, height: 11, rx: 1 }]],
    // storage / NAS: a disk stack
    Storage: [P("M-9,-7v14a9,3.2 0 0 0 18,0v-14"), ["ellipse", { cx: 0, cy: -7, rx: 9, ry: 3.2 }], P("M-9,0a9,3.2 0 0 0 18,0")],
    Printer: [P("M-6,-4V-10H6V-4"), ["rect", { x: -10, y: -4, width: 20, height: 9, rx: 1.5 }], P("M-6,2V9H6V2")],
    Camera: [["rect", { x: -10, y: -6, width: 15, height: 11, rx: 2 }], P("M5,-2L10,-5V4L5,1"), ["circle", { cx: -2.5, cy: -0.5, r: 2.6 }]],
    Power: [P("M2,-11L-7,1H0L-2,11L7,-1H0Z")],
    // anything else: a generic box with ports
    Network: [["rect", { x: -11, y: -6, width: 22, height: 12, rx: 2 }], P("M-7,1v2M-3,1v2M1,1v2M5,1v2"), ["circle", { cx: 7.5, cy: -2, r: 1, fill: 1 }]],
  };
  GLYPH.NAS = GLYPH.Storage;
  // clients: a laptop for Wi-Fi, a desktop for wired
  GLYPH.WifiClient = [["rect", { x: -8, y: -7, width: 16, height: 10, rx: 1.5 }], P("M-11,6H11")];
  GLYPH.WiredClient = [["rect", { x: -9, y: -9, width: 18, height: 12, rx: 1.5 }], P("M0,3V8M-5,8H5")];
  const BAND_SHORT = { "2.4 GHz": "2.4G", "5 GHz": "5G", "6 GHz": "6G", "60 GHz": "60G" };
  const rssiColor = v => v == null ? NOC.mute : v >= -67 ? NOC.up : v >= -75 ? NOC.warn : NOC.down;
  // ISP boxes: a cloud with a small glyph inside for how the line arrives
  const ISP_GLYPH = {
    satellite: [["rect", { x: -3.5, y: -3.5, width: 7, height: 7, rx: 1, transform: "rotate(-45)" }],
                ["rect", { x: -13, y: -2.5, width: 7, height: 5, transform: "rotate(-45)" }], ["rect", { x: 6, y: -2.5, width: 7, height: 5, transform: "rotate(-45)" }],
                P("M3.5,6a5,5 0 0 0 4,-4M3,10.5a9,9 0 0 0 8,-8")],
    fiber: [P("M-11,4C-5,4 -5,-4 0,-4S5,4 11,4"), P("M-11,-1C-5,-1 -4,-8 1,-8S6,-1 11,-1"), ["circle", { cx: 11, cy: 4, r: 1.6, fill: 1 }], ["circle", { cx: 11, cy: -1, r: 1.6, fill: 1 }]],
    cable: [["circle", { cx: 0, cy: 0, r: 8 }], ["circle", { cx: 0, cy: 0, r: 4 }], ["circle", { cx: 0, cy: 0, r: 1.2, fill: 1 }]],
    cellular: [P("M0,-2V10M-4,10H4"), ["circle", { cx: 0, cy: -4, r: 1.8, fill: 1 }], P("M-5,-9a7,7 0 0 0 0,10M5,-9a7,7 0 0 1 0,10M-8.5,-12a12,12 0 0 0 0,16M8.5,-12a12,12 0 0 1 0,16")],
    globe: [["circle", { cx: 0, cy: 0, r: 10 }], ["ellipse", { cx: 0, cy: 0, rx: 4.5, ry: 10 }], P("M-10,0H10M-8.5,-5H8.5M-8.5,5H8.5")],
  };
  function glyph(parent, parts, col, scale) {
    const gg = el("g", { fill: "none", stroke: col, "stroke-width": 1.7 / (scale || 1), "stroke-linecap": "round", "stroke-linejoin": "round",
      transform: scale ? `scale(${scale})` : "" }, parent);
    parts.forEach(([tag, a]) => { const x = Object.assign({}, a); if (x.fill) { x.fill = col; x.stroke = "none"; } el(tag, x, gg); });
  }
  const fmtBps = v => { const u = ["b/s", "kb/s", "Mb/s", "Gb/s", "Tb/s"]; let i = 0; while (v >= 1000 && i < 4) { v /= 1000; i++; } return (v < 10 && i ? v.toFixed(1) : Math.round(v)) + " " + u[i]; };
  const KEY = "lw-map-pos";
  // icons an admin can pick for a node (Customise); keep in step with ICONS in maplayout.py
  const ICONS = ["Router", "Switch", "Firewall", "Wireless", "Server", "Hypervisor", "Storage", "Printer", "Camera", "Power", "Network", "Zscaler"];

  // Clients ("Show clients") are not part of the force layout: they sit in rings around their AP or switch and move with it.
  function placeClients(all, links) {
    const byId = new Map(all.map(n => [n.id, n]));
    const kids = new Map();
    links.forEach(l => { if (!l.client) return; const p = byId.get(l.source), c = byId.get(l.target); if (p && c) (kids.get(p) || kids.set(p, []).get(p)).push(c); });
    const infra = all.filter(n => !n.client), cx = infra.reduce((t, n) => t + n.x, 0) / (infra.length || 1), cy = infra.reduce((t, n) => t + n.y, 0) / (infra.length || 1);
    kids.forEach((cs, p) => {
      cs.sort((a, b) => String(a.name).localeCompare(String(b.name)));
      const a0 = Math.atan2(p.y - cy, p.x - cx);
      let i = 0, ring = 0;
      while (i < cs.length) {
        const R = 74 + ring * 46, cap = Math.max(6, Math.floor(2 * Math.PI * R / 58)), n = Math.min(cap, cs.length - i);
        for (let j = 0; j < n; j++, i++) {
          const step = n < 6 && ring === 0 ? 0.62 : 2 * Math.PI / n;      // a few clients fan out away from the map; more go all round
          const a = a0 + (j - (n - 1) / 2) * step + ring * 0.3;
          const c = cs[i]; c._parent = p; c._dx = Math.cos(a) * R; c._dy = Math.sin(a) * R; c.x = p.x + c._dx; c.y = p.y + c._dy; c.fixed = true;
        }
        ring++;
      }
    });
  }

  function layout(all, links, W, H, iterations, saved) {
    const nodes = all.filter(n => !n.client);
    // room for the ring of clients round each AP or switch (see placeClients)
    const kidCount = {};
    links.forEach(l => { if (l.client) kidCount[l.source] = (kidCount[l.source] || 0) + 1; });
    const rad = n => { let c = kidCount[n.id] || 0, R = 74, r = 0; if (!c) return 0; while (c > 0) { r = R; c -= Math.max(6, Math.floor(2 * Math.PI * R / 58)); R += 46; } return r + 34; };
    nodes.forEach(n => { n._rad = rad(n); });
    links = links.filter(l => !l.client);
    const byId = new Map(nodes.map(n => [n.id, n]));
    nodes.forEach((n, i) => {
      const s = saved[n.id];
      if (s) { n.x = s[0]; n.y = s[1]; n.fixed = true; }
      else if (n.isp) { n.x = W / 2 + (i % 5 - 2) * 140; n.y = 50; }
      else { const a = 2 * Math.PI * i / Math.max(1, nodes.length); n.x = W / 2 + Math.cos(a) * W / 3 + Math.random() * 20; n.y = H / 2 + Math.sin(a) * H / 3 + Math.random() * 20; }
      n.vx = 0; n.vy = 0;
    });
    // WAN uplinks get a longer spring so the ISP box sits clear of its gateway and the labels have room
    const L = links.map(l => ({ a: byId.get(l.source), b: byId.get(l.target), len: l.protocol === "wan" ? 2.4 : 1.35 })).filter(l => l.a && l.b);
    const k = Math.sqrt((W * H) / Math.max(1, nodes.length)) * 0.75;
    L.forEach(l => { l.rest = Math.max(k * l.len, l.a._rad + l.b._rad + 30); });
    for (let it = 0; it < iterations; it++) {
      const t = 1 - it / iterations;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j]; let dx = a.x - b.x, dy = a.y - b.y; let d2 = dx * dx + dy * dy || 0.01;
          const f = (k * k) / d2; a.vx += dx * f * 0.05; a.vy += dy * f * 0.05; b.vx -= dx * f * 0.05; b.vy -= dy * f * 0.05;
        }
      }
      L.forEach(({ a, b, rest }) => {
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 0.01, f = (d - rest) / d * 0.08;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      });
      nodes.forEach(n => {
        n.vx += (W / 2 - n.x) * 0.002; n.vy += (H / 2 - n.y) * 0.002;
        if (!n.fixed) { const m = Math.min(40 * t + 2, Math.hypot(n.vx, n.vy)); const s = Math.hypot(n.vx, n.vy) || 1; n.x += n.vx / s * m; n.y += n.vy / s * m; }
        n.vx *= 0.5; n.vy *= 0.5;
      });
    }
    // the forces can push a small map far beyond the view, so Fit would shrink every node: pull free nodes back in
    const free = nodes.filter(n => !n.fixed);
    if (free.length > 1) {
      const xs = free.map(n => n.x), ys = free.map(n => n.y);
      const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
      const f = Math.min(1, (W - 160) / Math.max(1, x1 - x0), (H - 120) / Math.max(1, y1 - y0));
      if (f < 1) free.forEach(n => { n.x = W / 2 + (n.x - (x0 + x1) / 2) * f; n.y = H / 2 + (n.y - (y0 + y1) / 2) * f; });
    }
    // keep client rings from overlapping each other
    for (let pass = 0; pass < 60 && nodes.some(n => n._rad); pass++) {
      let moved = false;
      for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j], need = Math.max(a._rad + b._rad, a._rad + 40, b._rad + 40) + 10;
        if (need <= 50) continue;
        let dx = b.x - a.x, dy = b.y - a.y; const d = Math.hypot(dx, dy) || 0.01;
        if (d >= need) continue;
        const push = (need - d) / 2; dx /= d; dy /= d; moved = true;
        if (!a.fixed) { a.x -= dx * push * (b.fixed ? 2 : 1); a.y -= dy * push * (b.fixed ? 2 : 1); }
        if (!b.fixed) { b.x += dx * push * (a.fixed ? 2 : 1); b.y += dy * push * (a.fixed ? 2 : 1); }
      }
      if (!moved) break;
    }
    return L;
  }

  async function init() {
    const svg = document.getElementById("netmap");
    if (!svg) return;
    let data;
    try { const r = await fetch(svg.dataset.src, { credentials: "same-origin" }); data = await r.json(); }
    catch (e) { svg.outerHTML = '<div class="empty-state"><p>Could not load the map.</p></div>'; return; }
    if (!data.nodes.length) { svg.hidden = true; document.getElementById("map-empty").hidden = false; return; }
    // the shared layout (positions, labels, icons, lock) saved on the server; see static/maplayout.js
    const ML = window.LWMapLayout ? LWMapLayout.create(data.layout, KEY) : null;
    const host = svg.parentElement;
    let customising = false;
    const W = svg.clientWidth || 1000, H = svg.clientHeight || 700;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const view = { x: 0, y: 0, s: 1 };
    const defs = el("defs", {}, svg);
    const glow = el("filter", { id: "noc-glow", x: "-50%", y: "-50%", width: "200%", height: "200%" }, defs);
    el("feGaussianBlur", { stdDeviation: 4, result: "b" }, glow);
    const fm = el("feMerge", {}, glow); el("feMergeNode", { in: "b" }, fm); el("feMergeNode", { in: "SourceGraphic" }, fm);
    const dots = el("pattern", { id: "noc-dots", width: 28, height: 28, patternUnits: "userSpaceOnUse" }, defs);
    el("circle", { cx: 1, cy: 1, r: 1, fill: NOC.dot }, dots);
    el("rect", { x: -W, y: -H, width: 3 * W, height: 3 * H, fill: NOC.bg }, svg);
    el("rect", { x: -W, y: -H, width: 3 * W, height: 3 * H, fill: "url(#noc-dots)" }, svg);
    const root = el("g", {}, svg), gl = el("g", {}, root), gn = el("g", {}, root);
    const apply = () => root.setAttribute("transform", `translate(${view.x},${view.y}) scale(${view.s})`);

    function draw(keep) {
      gl.replaceChildren(); gn.replaceChildren();
      const L = layout(data.nodes, data.links, W, H, keep ? 120 : 400, keep && ML ? ML.positions() : {});
      placeClients(data.nodes, data.links);
      const byId = new Map(data.nodes.map(n => [n.id, n]));
      // links between the same two nodes (three WANs to the Internet, a LAG) fan out as curves
      const pairs = new Map();
      data.links.forEach(l => { const k = [String(l.source), String(l.target)].sort().join("|"); (pairs.get(k) || pairs.set(k, []).get(k)).push(l); });
      const lines = data.links.map(l => {
        const a = byId.get(l.source), b = byId.get(l.target); if (!a || !b) return null;
        const sib = pairs.get([String(l.source), String(l.target)].sort().join("|"));
        const i = sib.indexOf(l), bend = (i - (sib.length - 1) / 2) * 28 * (String(l.source) < String(l.target) ? 1 : -1);
        const u = l.util, wan = l.protocol === "wan", down = wan && l.up === false, wifi = l.client && !l.wired;
        const color = l.client ? (wifi ? rssiColor(l.rssi) : NOC.wanLine) : down ? NOC.down : u == null ? NOC.idle : u >= 80 ? NOC.down : u >= 50 ? NOC.warn : NOC.up;
        const w = l.client ? 1.3 : l.speed >= 10000 ? 3.6 : l.speed >= 1000 ? 2.4 : 1.6;
        const g = el("g", {}, gl);
        // a soft halo under a glowing core; idle links stay dim
        el("path", { fill: "none", stroke: l.mesh ? NOC.mute : color, "stroke-width": w + 5, opacity: u == null && !down ? 0.25 : 0.16, "stroke-linecap": "round", class: "halo" }, g);
        const line = el("path", { fill: "none", stroke: l.mesh ? NOC.mute : color, "stroke-width": l.mesh ? 1.8 : w, "stroke-linecap": "round",
          filter: l.client || (u == null && !down) ? "" : "url(#noc-glow)", "stroke-dasharray": wifi ? "2 4" : l.mesh || down ? "6 6" : "" }, g);
        const hit = el("path", { fill: "none", stroke: "transparent", "stroke-width": 14 }, g);
        // the label: speed, and for a WAN its name and speed over its live throughput
        // every link: its speed, and under it the live traffic each way. The arrows follow the drawing: ↑ is traffic
        // towards the node higher up (for a WAN, upload to the ISP), ↓ towards the one lower down.
        const ab = wan ? l.up_bps : l.ab_bps, ba = wan ? l.down_bps : l.ba_bps;
        const tp = ab != null || ba != null ? { ab: fmtBps(ab || 0), ba: fmtBps(ba || 0) } : null;
        const head = wan ? [l.wan, l.speed_label || "speed ?", down ? "down" : ""].filter(Boolean).join(" · ")
                         : (l.mesh ? "mesh" + (l.speed_label ? " · " + l.speed_label : "") : (l.speed_label || "speed ?"));    // every link gets a label
        const rows = l.client ? []      // a client's signal and band are written under the client itself, so rings of clients stay legible
                              : [head, tp ? "↑" + tp.ab + " ↓" + tp.ba : ""].filter(Boolean);
        let tag = null;
        if (rows.length) {
          tag = el("g", { "pointer-events": "none" }, g);
          const bg = el("rect", { rx: 8, fill: NOC.pill, stroke: wifi ? color : wan ? (down ? NOC.down : NOC.wanLine) : NOC.pillLine, "stroke-width": 1, "stroke-opacity": wifi ? 0.6 : 1 }, tag);
          const tx = el("text", { "text-anchor": "middle", "font-size": wan ? 10.5 : l.client ? 8.5 : 9.5, "font-weight": 600, fill: wifi ? color : wan ? NOC.wanInk : "#9fb6cb", "font-family": css("--mono") }, tag);
          rows.forEach((r, k) => { const ts = el("tspan", { x: 0, dy: k ? 13 : 0 }, tx); ts.textContent = r; });
          tx.setAttribute("y", rows.length > 1 ? -2 : 3.5);
          tag._bg = bg; tag._tx = tx; tag._rows = rows; tag._tp = l.client ? null : tp;
        }
        const t = el("title", {}, hit);
        const speed = l.speed ? (l.speed >= 1000 ? l.speed / 1000 + " Gb/s" : l.speed + " Mb/s") : "speed unknown";
        const via = { lldp: "LLDP", cdp: "CDP", manual: "drawn by hand", "unifi-port": "seen on a UniFi switch port", wan: "WAN uplink" };
        const how = (l.sources || [l.protocol]).map(p => via[p] || (p || "").toUpperCase()).join(", ");
        t.textContent = l.client
          ? (wifi ? `${b.name} on ${a.name}\n${l.ssid || "Wi-Fi"} · ${l.band || ""}${l.channel ? " ch " + l.channel : ""}\nsignal ${l.rssi != null ? Math.round(l.rssi) + " dBm" : "?"}${l.snr != null ? ", SNR " + Math.round(l.snr) + " dB" : ""}${l.retry_pct != null ? ", retries " + l.retry_pct + "%" : ""}${l.tx_rate_mbps ? "\nlink " + Math.round(l.tx_rate_mbps) + " Mb/s" : ""}`
                  : `${b.name} on ${a.name} ${l.a_port || ""}\nwired client`) + (tp ? `\n↓ ${tp.ab}  ↑ ${tp.ba}` : "")
          : wan
          ? `${a.name} ${l.wan || ""} → ${b.name}\n${down ? "DOWN · " : ""}${speed}${l.wan_ip ? " · " + l.wan_ip : ""}` +
            `${l.down_bps != null ? "\n↓ " + fmtBps(l.down_bps) + "  ↑ " + fmtBps(l.up_bps || 0) : ""}${u != null ? " (" + Math.round(u) + "% used)" : ""}` +
            `${l.latency_ms != null ? "\nlatency " + l.latency_ms + " ms" : ""}${l.loss_pct != null ? ", loss " + l.loss_pct + "%" : ""}`
          : `${a.name} ${l.a_port || ""} ↔ ${b.name} ${l.b_port || ""}\n${l.mesh ? "Wireless mesh uplink" : how}, ${speed}${u != null ? ", " + Math.round(u) + "% used" : ""}${l.bps != null ? " (" + fmtBps(l.bps) + ")" : ""}`;
        return { a, b, line, hit, tag, bend, halo: g.querySelector(".halo") };
      }).filter(Boolean);
      const nodes = data.nodes.map(n => {
        const g = el("g", { style: "cursor:pointer" }, gn);
        const ext = n.status === "external";
        const col = RING[n.status] || NOC.off;
        let r, labelY = 40;
        if (n.client) {
          // a randomised (private) MAC gets a dashed amber ring: the same device may reappear under another address
          r = el("circle", { r: 11, fill: NOC.panel, stroke: n.private ? NOC.warn : NOC.mute, "stroke-width": 1.5, "stroke-dasharray": n.private ? "3 2" : "" }, g);
          glyph(g, GLYPH[n.wired ? "WiredClient" : "WifiClient"], "#b9c8d6", 0.62);
          labelY = 22;
        } else if (n.isp) {
          // an ISP: a glowing box holding a cloud, with how the line arrives (fibre, cable, satellite...) inside the cloud
          // and its name under it; Zscaler gets its own mark instead of the cloud
          const [ring, ink] = ISP_RING[n.kind] || ISP_RING.globe;
          r = el("rect", { x: -36, y: -25, width: 72, height: 50, rx: 10, fill: NOC.pill, stroke: n.status === "down" ? NOC.down : ring, "stroke-width": 2.5,
            filter: "url(#noc-glow)", "stroke-dasharray": n.named ? "" : "4 3" }, g);
          if (n.kind === "zscaler") {
            zsMark(g, 2);
          } else {
            el("path", { d: CLOUD, transform: "scale(1.45) translate(0,-1)", fill: ring, "fill-opacity": 0.14, stroke: ink, "stroke-width": 1.4, "stroke-linejoin": "round" }, g);
            if (n.kind !== "globe" && ISP_GLYPH[n.kind]) { const gi = el("g", { transform: "translate(0,3)" }, g); glyph(gi, ISP_GLYPH[n.kind], ink, 0.65); }
          }
          labelY = 41;
        } else {
          r = el("circle", { r: 23, fill: NOC.panel, stroke: col, "stroke-width": 2.5, filter: ext ? "" : "url(#noc-glow)",
            "stroke-dasharray": ext ? "4 3" : "" }, g);
          el("circle", { r: 18, fill: ROLE[(ML && ML.icon(n.id)) || (n.ap ? "Wireless" : n.type)] || "#56677a", opacity: 0.2 }, g);
          if (ext) {
            const q = el("text", { "text-anchor": "middle", y: 5, "font-size": 14, "font-weight": 600, fill: NOC.mute, "font-family": css("--mono") }, g);
            q.textContent = "?";
          } else if ((ML && ML.icon(n.id)) === "Zscaler" || (!(ML && ML.icon(n.id)) && n.type === "Zscaler")) {
            zsMark(g, 1.3);
          } else {
            glyph(g, GLYPH[(ML && ML.icon(n.id)) || (n.ap ? "Wireless" : n.type)] || GLYPH.Network, NOC.ink, 1.05);
          }
        }
        const lbl = el("text", { "text-anchor": "middle", y: labelY, "font-size": n.client ? 9.5 : 12, fill: n.client ? "#a9bccd" : NOC.ink, "font-family": css("--body"), "font-weight": n.client ? 500 : 600 }, g);
        const maxLen = n.client ? 13 : 24;
        const shown = (!n.client && !n.isp && ML && ML.label(n.id)) || n.name;      // an admin's own label for the node
        lbl.textContent = shown.length > maxLen ? shown.slice(0, maxLen - 1) + "…" : shown;
        if (n.client) {
          const lk = data.links.find(l => l.target === n.id);
          const txt = lk && !lk.wired ? [lk.rssi != null ? Math.round(lk.rssi) + " dBm" : "", BAND_SHORT[lk.band] || lk.band || ""].filter(Boolean).join(" · ") : (lk && lk.a_port) || "wired";
          const st = el("text", { "text-anchor": "middle", y: labelY + 11, "font-size": 9, "font-weight": 600, fill: lk && !lk.wired ? rssiColor(lk.rssi) : NOC.mute, "font-family": css("--mono") }, g);
          st.textContent = txt;
          r.setAttribute("stroke", lk && !lk.wired ? rssiColor(lk.rssi) : NOC.mute);
        }
        const subText = n.client ? "" : n.ap && n.clients != null ? n.clients + (n.clients === 1 ? " client" : " clients") : n.isp && n.starlink ? n.starlink.line : (!n.isp && n.platform ? n.platform : "");
        if (subText) {
          const slc = n.starlink ? { down: NOC.down, warn: NOC.warn }[n.starlink.status] : null;     // a Starlink box's live line
          const c = el("text", { "text-anchor": "middle", y: labelY + 14, "font-size": 10.5, fill: slc || NOC.mute, "font-family": css("--body") }, g);
          c.textContent = subText.length > 30 ? subText.slice(0, 29) + "…" : subText;
        }
        const t = el("title", {}, g); t.textContent = n.client ? `${n.name}\n${n.wired ? "Wired" : "Wi-Fi"} client${n.ip ? " · " + n.ip : ""}${n.platform ? "\n" + n.platform : ""}${n.kind_hint ? " · " + n.kind_hint : ""}${n.mac ? "\n" + n.mac : ""}${n.private ? "\nRandomised (private) MAC: may reappear under another address" : ""}` : n.isp ? `${n.name}\nInternet provider${n.named ? "" : " (name it under the map)"}${n.starlink ? "\nStarlink dish: " + n.starlink.tip + "\nClick for the dish page" : ""}` : `${n.name}\n${n.ap ? "Access point" : (n.type || "")}${n.ip ? " · " + n.ip : ""}${n.site ? " · " + n.site : ""}\n${n.status}${n.ap && n.clients != null ? " · " + n.clients + " clients" : ""}` +
          (n.merged && n.merged.length ? "\nSeen as: " + n.merged.map(m => m.name + " (" + m.source + ")").join(", ") : "") +
          (shown !== n.name ? "\nLabelled \"" + shown + "\" on this map" : "");
        if (String(n.id) === svg.dataset.focus) r.setAttribute("stroke-width", 5);
        return { n, g };
      });
      const place = () => {
        lines.forEach(({ a, b, line, hit, tag, bend, halo }) => {
          const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
          const cx = (a.x + b.x) / 2 - dy / len * bend * 2, cy = (a.y + b.y) / 2 + dx / len * bend * 2;
          const d = `M${a.x},${a.y}Q${cx},${cy} ${b.x},${b.y}`;
          line.setAttribute("d", d); hit.setAttribute("d", d); if (halo) halo.setAttribute("d", d);
          if (tag) {
            const mx = (a.x + 2 * cx + b.x) / 4, my = (a.y + 2 * cy + b.y) / 4;     // the curve's midpoint
            tag.setAttribute("transform", `translate(${mx},${my})`);
            if (tag._tp) {          // keep ↑ pointing at whichever end is higher on screen
              const up = a.y >= b.y ? tag._tp.ab : tag._tp.ba, dn = a.y >= b.y ? tag._tp.ba : tag._tp.ab;
              const last = tag._tx.lastChild, txt = "↑" + up + " ↓" + dn;
              if (last.textContent !== txt) last.textContent = txt;
            }
            if (!tag._w) { try { tag._w = Math.max(...[...tag._tx.children].map(c => c.getComputedTextLength())); } catch (e) { tag._w = 0; } }
            const w = (tag._w || Math.max(...tag._rows.map(r => r.length)) * 6.3) + 12, h = tag._rows.length > 1 ? 31 : 15;
            tag._bg.setAttribute("x", -w / 2); tag._bg.setAttribute("y", tag._rows.length > 1 ? -14 : -7.5); tag._bg.setAttribute("width", w); tag._bg.setAttribute("height", h);
          }
        });
        nodes.forEach(({ n, g }) => g.setAttribute("transform", `translate(${n.x},${n.y})`));
      };
      place();
      nodes.forEach(({ n, g }) => {
        let moved = false;
        g.addEventListener("pointerdown", ev => {
          ev.stopPropagation(); g.setPointerCapture(ev.pointerId); moved = false;
          const start = { x: ev.clientX, y: ev.clientY, nx: n.x, ny: n.y };
          const move = e => { const dx = (e.clientX - start.x) / view.s * (W / svg.clientWidth), dy = (e.clientY - start.y) / view.s * (H / svg.clientHeight);
            if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
            if (ML && ML.locked()) return;      // a locked layout stays put; a click still opens the device
            n.x = start.nx + dx; n.y = start.ny + dy; n.fixed = true;
            if (n.client && n._parent) { n._dx = n.x - n._parent.x; n._dy = n.y - n._parent.y; }
            else data.nodes.forEach(c => { if (c._parent === n) { c.x = n.x + c._dx; c.y = n.y + c._dy; } });
            place(); };
          const up = () => { g.removeEventListener("pointermove", move); g.removeEventListener("pointerup", up);
            if (moved && !(ML && ML.locked())) savePos(n.client && n._parent ? n._parent : n);
            if (!moved && customising && !n.client && !n.isp) { edit(n); return; }
            if (!moved && typeof n.id === "number") location.href = "/devices/" + n.id + "?tab=neighbours";
            else if (!moved && n.href) location.href = n.href; };
          g.addEventListener("pointermove", move); g.addEventListener("pointerup", up);
        });
      });
      persist(keep);
    }
    const positions = () => { const pos = {}; data.nodes.forEach(n => { if (!n.client) pos[n.id] = [Math.round(n.x), Math.round(n.y)]; }); return pos; };
    function savePos(n) { if (ML) ML.savePos({ [n.id]: [Math.round(n.x), Math.round(n.y)] }); }
    // after a draw: an admin saves nodes the shared layout doesn't have yet (all of them after Re-arrange);
    // anyone else keeps the arrangement in this browser. Nothing is saved while the layout is locked.
    function persist(keep) {
      if (!ML || ML.locked()) return;
      const pos = positions();
      if (!keep) { ML.savePos(pos, true); return; }
      if (!ML.shared()) { ML.savePos(pos); return; }
      const miss = ML.missing(Object.keys(pos));
      if (miss.length) ML.savePos(Object.fromEntries(miss.map(id => [id, pos[id]])));
    }
    function edit(n) {
      const r = svg.getBoundingClientRect(), hr = host.getBoundingClientRect();
      const sx = r.left - hr.left + (n.x * view.s + view.x) * r.width / W, sy = r.top - hr.top + (n.y * view.s + view.y) * r.height / H;
      LWMapLayout.editor(host, { name: n.name, label: ML.label(n.id), icon: ML.icon(n.id), icons: ICONS, x: sx, y: sy,
        autoIcon: n.ap ? "Access point" : (GLYPH[n.type] || n.type === "Zscaler" ? n.type : "Network"),
        save: async (label, icon) => { const ok = await ML.saveCustom(n.id, label, icon); if (ok) { draw(true); } return ok; } });
    }
    function fit() {
      const xs = data.nodes.map(n => n.x), ys = data.nodes.map(n => n.y);
      const minX = Math.min(...xs) - 60, maxX = Math.max(...xs) + 60, minY = Math.min(...ys) - 50, maxY = Math.max(...ys) + 60;
      view.s = Math.min(2, W / (maxX - minX), H / (maxY - minY)); view.x = (W - (maxX + minX) * view.s) / 2; view.y = (H - (maxY + minY) * view.s) / 2; apply();
    }
    draw(true); fit();
    svg.addEventListener("wheel", ev => { ev.preventDefault(); const f = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
      const r = svg.getBoundingClientRect(), mx = (ev.clientX - r.left) * W / r.width, my = (ev.clientY - r.top) * H / r.height;
      view.x = mx - (mx - view.x) * f; view.y = my - (my - view.y) * f; view.s *= f; apply(); }, { passive: false });
    svg.addEventListener("pointerdown", ev => {
      const start = { x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y }; svg.style.cursor = "grabbing";
      const move = e => { view.x = start.vx + (e.clientX - start.x) * W / svg.clientWidth; view.y = start.vy + (e.clientY - start.y) * H / svg.clientHeight; apply(); };
      const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); svg.style.cursor = "grab"; };
      window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
    });
    document.getElementById("map-fit")?.addEventListener("click", fit);
    const relayout = document.getElementById("map-relayout");
    relayout?.addEventListener("click", () => {
      if (ML && ML.locked()) return;
      data.nodes.forEach(n => { n.fixed = false; }); if (ML) ML.clearLocal(); draw(false); fit(); });
    if (ML) {
      ML.toolbar(document.getElementById("map-actions"), { positions, relayout,
        customise: on => { customising = on; svg.style.cursor = on ? "crosshair" : "grab"; if (!on) host.querySelector(".map-editor")?.remove(); } });
      // the dashboard widget has no buttons: say when its layout is locked
      if (!document.getElementById("map-actions") && ML.locked()) svg.setAttribute("aria-label", "Network map (layout locked)");
    }
  }
  document.addEventListener("DOMContentLoaded", init);
})();
