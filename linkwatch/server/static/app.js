// Menus in the top bar, "select all" boxes, and live filtering of tables.
(function () {
  document.addEventListener("DOMContentLoaded", () => {
    // in the left-sidebar layout the section menus are an accordion that stays open; elsewhere they are dropdowns
    const sidebar = () => document.documentElement.dataset.layout === "sidebar" && matchMedia("(min-width: 901px)").matches;
    const all = [...document.querySelectorAll("details.menu")];
    const pops = () => sidebar() ? all.filter(m => !m.closest(".menus")) : all;
    if (!sidebar()) all.forEach(m => { m.open = false; });
    all.forEach(m => m.addEventListener("toggle", () => { if (m.open && pops().includes(m)) pops().forEach(o => { if (o !== m) o.open = false; }); }));
    document.addEventListener("click", e => { if (!e.target.closest("details.menu")) pops().forEach(m => { m.open = false; }); });
    document.addEventListener("keydown", e => { if (e.key === "Escape") pops().forEach(m => { if (m.open) { m.open = false; m.querySelector("summary").focus(); } }); });
    document.querySelectorAll("[data-check-all]").forEach(box => box.addEventListener("change", () => {
      document.querySelectorAll(`input[name="${box.dataset.checkAll}"]`).forEach(c => { c.checked = box.checked; });
    }));
  });
})();

// Integration sync progress: the bar on an integration's page and the "syncing" note on the Integrations list.
(function () {
  const esc = s => String(s == null ? "" : s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const get = url => fetch(url, { headers: { Accept: "application/json" }, credentials: "same-origin" }).then(r => r.ok ? r.json() : null).catch(() => null);

  function drawBar(el, sp) {
    const running = !!(sp && sp.running);
    el.classList.toggle("running", running);
    if (running) {
      const pct = sp.percent == null ? null : sp.percent;
      el.innerHTML = `<div class="sb-top"><b>Syncing</b> <span class="sb-stage">${esc(sp.stage)}</span>` +
        (sp.detail ? ` <span class="dim">· ${esc(sp.detail)}</span>` : "") +
        `<span class="sb-right dim">${sp.total ? `${sp.done || 0} of ${sp.total} · ` : ""}${Math.round(sp.elapsed)} s</span></div>` +
        `<div class="sb-track${pct == null ? " indet" : ""}"><b style="width:${pct == null ? 30 : pct}%"></b></div>`;
      el.hidden = false;
    } else if (sp && sp.last) {
      const steps = (sp.steps || []).filter(x => x.seconds >= 0.1);
      el.innerHTML = `<div class="sb-top ${sp.ok === false ? "bad" : "dim"}">Last sync ${sp.last.ok ? "took" : "failed after"} ${sp.last.seconds} s` +
        (steps.length > 1 ? ` <details class="sb-steps"><summary>steps</summary>${steps.map(x => `${esc(x.stage)} ${x.seconds} s`).join(" · ")}</details>` : "") + `</div>`;
      el.hidden = false;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-sync]").forEach(el => {
      const iid = el.dataset.sync;
      let wasRunning = el.dataset.running === "1";
      const btn = document.querySelector(`[data-sync-btn="${iid}"]`);
      const tick = async () => {
        const sp = await get(`/ui/sync/${iid}`);
        if (sp) {
          drawBar(el, sp);
          if (btn) btn.disabled = !!sp.running;
          if (wasRunning && !sp.running) { location.reload(); return; }   // finished: show the new data
          wasRunning = !!sp.running;
        }
        setTimeout(tick, wasRunning ? 1000 : 5000);     // fast while syncing, slow to notice a scheduled sync starting
      };
      setTimeout(tick, wasRunning ? 300 : 5000);
    });
    const list = document.querySelector("[data-sync-list]");
    if (list) {
      const minis = [...list.querySelectorAll("[data-sync-mini]")];
      let busy = minis.some(m => !m.hidden);
      const tick = async () => {
        const all = await get("/ui/sync");
        if (all) {
          const was = busy;
          busy = false;
          minis.forEach(m => {
            const sp = all[m.dataset.syncMini];
            m.hidden = !sp;
            if (sp) { busy = true; m.textContent = ` · syncing ${sp.stage}${sp.total ? ` (${sp.done || 0}/${sp.total})` : ""}`; }
          });
          if (was && !busy) { location.reload(); return; }
        }
        setTimeout(tick, busy ? 1500 : 6000);
      };
      setTimeout(tick, busy ? 500 : 6000);
    }
  });
})();
