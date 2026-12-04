// AI assistant chat: sends a question, then polls until the model has answered.
// Answers are Markdown from the model; they are escaped first and only a small, safe subset is rendered,
// and only links to pages inside VisCon1 (paths starting with "/") become links.
(function () {
  const log = document.getElementById("ai-log");
  const form = document.getElementById("ai-form");
  if (!log || !form) return;
  const box = document.getElementById("ai-q");
  const send = document.getElementById("ai-send");
  const empty = document.getElementById("ai-empty");
  const KEY = "viscon1.assistant.conversation";
  let conv = null;
  try { conv = sessionStorage.getItem(KEY); } catch (e) { /* private mode */ }

  const LABELS = {
    network_overview: "network overview", search_devices: "devices", device_detail: "device detail",
    device_history: "device history", list_alerts: "alerts", recent_events: "event log",
    list_path_probes: "path probes", path_probe_detail: "path detail", speed_tests: "speed tests",
    list_pollers: "pollers", list_integrations: "integrations", integration_data: "integration data",
    learned_baselines: "what's normal", search_memory: "memory",
  };

  function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function inline(s) {
    // s is already escaped
    s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
    s = s.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
    s = s.replace(/(^|[^*])\*([^*\s][^*]*)\*/g, "$1<i>$2</i>");
    s = s.replace(/\[([^\]]+)\]\((\/[^)\s]*)\)/g, (m, text, href) =>
      /^\/\//.test(href) ? text : `<a href="${href}">${text}</a>`);
    s = s.replace(/\[([^\]]+)\]\((https?:[^)\s]*)\)/g, "$1");   // no outside links
    return s;
  }

  function md(src) {
    const lines = esc(src || "").split("\n");
    const out = [];
    let list = null, para = [], code = null, table = null;
    const flushPara = () => { if (para.length) { out.push("<p>" + inline(para.join(" ")) + "</p>"); para = []; } };
    const flushList = () => { if (list) { out.push(`<${list.tag}>` + list.items.map(i => "<li>" + inline(i) + "</li>").join("") + `</${list.tag}>`); list = null; } };
    const flushTable = () => {
      if (!table) return;
      const rows = table.filter(r => !/^\s*\|?\s*:?-{2,}/.test(r));
      const cells = r => r.replace(/^\s*\|/, "").replace(/\|\s*$/, "").split("|").map(c => inline(c.trim()));
      let h = "<div class=\"scroll\"><table>";
      rows.forEach((r, i) => { const t = i === 0 ? "th" : "td"; h += "<tr>" + cells(r).map(c => `<${t}>${c}</${t}>`).join("") + "</tr>"; });
      out.push(h + "</table></div>"); table = null;
    };
    for (const line of lines) {
      if (code !== null) {
        if (/^\s*```/.test(line)) { out.push("<pre>" + code.join("\n") + "</pre>"); code = null; } else code.push(line);
        continue;
      }
      if (/^\s*```/.test(line)) { flushPara(); flushList(); flushTable(); code = []; continue; }
      if (/^\s*\|.*\|\s*$/.test(line)) { flushPara(); flushList(); (table = table || []).push(line); continue; }
      flushTable();
      let m;
      if ((m = line.match(/^\s*#{1,6}\s+(.*)$/))) { flushPara(); flushList(); out.push("<h4>" + inline(m[1]) + "</h4>"); continue; }
      if ((m = line.match(/^\s*[-*•]\s+(.*)$/))) { flushPara(); if (!list || list.tag !== "ul") { flushList(); list = { tag: "ul", items: [] }; } list.items.push(m[1]); continue; }
      if ((m = line.match(/^\s*\d+[.)]\s+(.*)$/))) { flushPara(); if (!list || list.tag !== "ol") { flushList(); list = { tag: "ol", items: [] }; } list.items.push(m[1]); continue; }
      if (!line.trim()) { flushPara(); flushList(); continue; }
      if (list && /^\s{2,}/.test(line)) { list.items[list.items.length - 1] += " " + line.trim(); continue; }
      flushList(); para.push(line.trim());
    }
    if (code !== null) out.push("<pre>" + code.join("\n") + "</pre>");
    flushPara(); flushList(); flushTable();
    return out.join("");
  }

  function steps(tools) {
    if (!tools || !tools.length) return "";
    return "<div class=\"ai-steps\">Looked at: " + tools.map(t =>
      `<span class="tag" title="${esc(JSON.stringify(t.args || {}))}">${esc(LABELS[t.name] || t.name)}</span>`).join(" ") + "</div>";
  }

  function bubble(cls, html) {
    if (empty) empty.hidden = true;
    const d = document.createElement("div");
    d.className = "ai-msg " + cls;
    d.innerHTML = html;
    log.appendChild(d);
    d.scrollIntoView({ block: "end", behavior: "smooth" });
    return d;
  }

  function show(el, q) {
    if (q.state === "running") {
      el.className = "ai-msg a";
      el.innerHTML = steps(q.tools) + `<span class="dim ai-dots">${q.tools && q.tools.length ? "Still working" : "Thinking"}</span>`;
    } else if (q.state === "error") {
      el.className = "ai-msg a err";
      el.innerHTML = steps(q.tools) + esc(q.error || "Failed.");
    } else {
      el.className = "ai-msg a";
      const secs = q.duration_ms ? (q.duration_ms / 1000).toFixed(1) + " s" : "";
      el.innerHTML = steps(q.tools) + md(q.answer) +
        `<div class="ai-meta">${esc(q.model || "")}${secs ? " · " + secs : ""}${q.redactions ? " · " + q.redactions + " secret" + (q.redactions === 1 ? "" : "s") + " kept out" : ""}` +
        ` <span class="ai-rate"><button type="button" class="btn sm${q.rating === 1 ? " on" : ""}" data-rate="1" title="Helpful: remember this answer">👍</button>` +
        `<button type="button" class="btn sm${q.rating === -1 ? " on" : ""}" data-rate="-1" title="Wrong: leave it out of what the assistant remembers">👎</button></span></div>`;
      el.querySelectorAll("[data-rate]").forEach(b => b.addEventListener("click", async () => {
        const want = Number(b.dataset.rate) === q.rating ? 0 : Number(b.dataset.rate);
        const r = await fetch(`/assistant/rate/${q.id}`, { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ rating: want }) });
        if (r.ok) { q.rating = want || null; show(el, q); }
      }));
    }
  }

  async function poll(id, el) {
    let wait = 1000;
    for (;;) {
      await new Promise(r => setTimeout(r, wait));
      wait = Math.min(wait + 500, 3000);
      let q;
      try {
        const r = await fetch(`/assistant/q/${id}`, { headers: { Accept: "application/json" } });
        if (!r.ok) throw new Error(r.status === 401 ? "Signed out. Reload the page." : `HTTP ${r.status}`);
        q = await r.json();
      } catch (e) { show(el, { state: "error", error: String(e.message || e) }); return; }
      show(el, q);
      if (q.state !== "running") return;
    }
  }

  async function ask(text) {
    text = text.trim();
    if (!text) return;
    bubble("q", esc(text));
    const el = bubble("a", "<span class=\"dim ai-dots\">Thinking</span>");
    box.value = ""; send.disabled = true;
    try {
      const r = await fetch("/assistant/ask", { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ question: text, conversation: conv }) });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) { show(el, { state: "error", error: body.detail || `HTTP ${r.status}` }); return; }
      conv = body.conversation;
      try { sessionStorage.setItem(KEY, conv); } catch (e) { /* ignore */ }
      await poll(body.id, el);
    } catch (e) {
      show(el, { state: "error", error: String(e.message || e) });
    } finally { send.disabled = false; box.focus(); }
  }

  form.addEventListener("submit", e => { e.preventDefault(); if (!send.disabled) ask(box.value); });
  box.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); form.requestSubmit(); } });
  document.querySelectorAll("[data-example]").forEach(b => b.addEventListener("click", () => ask(b.textContent)));
  const reset = document.getElementById("ai-new");
  if (reset) reset.addEventListener("click", () => {
    conv = null; try { sessionStorage.removeItem(KEY); } catch (e) { /* ignore */ }
    log.querySelectorAll(".ai-msg").forEach(n => n.remove()); if (empty) empty.hidden = false; box.focus();
  });

  // restore this tab's conversation after a reload
  if (conv) {
    fetch(`/assistant/conversation/${encodeURIComponent(conv)}`).then(r => r.ok ? r.json() : { items: [] }).then(d => {
      for (const q of d.items || []) {
        bubble("q", esc(q.question));
        const el = bubble("a", "");
        show(el, q);
        if (q.state === "running") poll(q.id, el);
      }
    }).catch(() => {});
  }
  if (box.value) box.focus();
})();
