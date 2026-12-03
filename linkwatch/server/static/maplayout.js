// Shared, lockable map layouts (see maplayout.py), used by map.js (network map) and layers.js (Layer 2 / Layer 3).
// Admins save the layout to the server for everyone; a locked layout can't be dragged, re-arranged or reset.
// Viewers see the shared layout and, while it's unlocked, can drag nodes for themselves (kept in this browser only).
window.LWMapLayout = (function () {
  const LOCK = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true" style="vertical-align:-1px;margin-right:4px"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
  const UNLOCK = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true" style="vertical-align:-1px;margin-right:4px"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.5-2"/></svg>';

  async function post(path, body) {
    const r = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    let j = null;
    try { j = await r.json(); } catch (e) { /* not JSON */ }
    if (!r.ok) { const err = new Error((j && j.detail) || "HTTP " + r.status); err.status = r.status; throw err; }
    return j;
  }
  const readLocal = key => { try { return JSON.parse(localStorage.getItem(key) || "{}") || {}; } catch (e) { return {}; } };
  const writeLocal = (key, v) => { try { localStorage.setItem(key, JSON.stringify(v)); } catch (e) { /* storage blocked */ } };

  function create(layout, key) {
    const S = Object.assign({ map: "net", site: "", pos: {}, labels: {}, icons: {}, locked: false, can_edit: false }, layout || {});
    const listeners = [];
    let status = null;            // the little text next to the buttons
    const changed = () => listeners.forEach(f => f(S));
    function note(msg, bad) {
      if (!status) return;
      status.textContent = msg || "";
      status.style.color = bad ? "#ff5a63" : "#a9bccd";
    }
    function describe() {
      if (S.locked) return "Locked" + (S.locked_by ? " by " + S.locked_by : "") + (S.locked_at ? ", " + new Date(S.locked_at).toLocaleDateString() : "");
      return S.can_edit ? "" : "Your moves stay in this browser";
    }
    function failed(e) {
      if (e.status === 409) { S.locked = true; changed(); }
      note("Not saved: " + e.message, true);
    }
    const api = {
      state: S,
      locked: () => !!S.locked,
      shared: () => !!S.can_edit && !S.locked,
      canEdit: () => !!S.can_edit,
      onChange: f => listeners.push(f),
      label: id => S.labels[id] || "",
      icon: id => S.icons[id] || "",
      // the shared positions win; the browser's own fill in nodes the shared layout doesn't have yet
      positions: () => Object.assign({}, readLocal(key), S.pos),
      missing: ids => ids.filter(id => !S.pos[id]),
      clearLocal: () => { try { localStorage.removeItem(key); } catch (e) { /* storage blocked */ } },
      async savePos(pos, replace) {
        if (S.locked) return;
        if (!S.can_edit) { writeLocal(key, Object.assign(readLocal(key), pos)); return; }
        Object.assign(S.pos, pos);
        try { Object.assign(S, await post("/ui/map/layout", { map: S.map, site: S.site, pos, replace: !!replace })); note(describe()); }
        catch (e) { failed(e); }
      },
      async saveCustom(id, label, icon) {
        try { Object.assign(S, await post("/ui/map/layout", { map: S.map, site: S.site, labels: { [id]: label || null }, icons: { [id]: icon || null } })); note(describe()); changed(); return true; }
        catch (e) { failed(e); return false; }
      },
      async setLocked(locked, pos) {
        try { Object.assign(S, await post("/ui/map/layout/lock", { map: S.map, site: S.site, locked, pos: locked ? pos : undefined })); note(describe()); changed(); }
        catch (e) { failed(e); }
      },
      async reset() {
        try { Object.assign(S, await post("/ui/map/layout/reset", { map: S.map, site: S.site })); note(describe()); changed(); return true; }
        catch (e) { failed(e); return false; }
      },
      // Adds the lock button (admins) and the lock state to a map's button row, and keeps Re-arrange in step.
      // hooks: { positions(): {id: [x, y]}, relayout: the Re-arrange button, customise: optional callback(on) }
      toolbar(bar, hooks) {
        if (!bar) return;
        status = document.createElement("span");
        status.className = "map-lock-note";
        status.style.cssText = "font-size:12px;color:#a9bccd;align-self:center;margin-right:4px;white-space:nowrap";
        bar.prepend(status);
        let edit = null, lock = null, customising = false;
        if (S.can_edit && hooks.customise) {
          edit = document.createElement("button");
          edit.type = "button"; edit.className = "btn sm"; edit.textContent = "Customise";
          edit.title = "Click a device to change its label or icon";
          edit.addEventListener("click", () => { customising = !customising; render(); hooks.customise(customising); });
          bar.append(edit);
        }
        if (S.can_edit) {
          lock = document.createElement("button");
          lock.type = "button"; lock.className = "btn sm";
          lock.addEventListener("click", async () => {
            lock.disabled = true;
            await api.setLocked(!S.locked, S.locked ? undefined : hooks.positions());
            lock.disabled = false;
          });
          bar.append(lock);
        }
        function render() {
          if (S.locked && customising) { customising = false; hooks.customise && hooks.customise(false); }
          if (lock) {
            lock.innerHTML = (S.locked ? UNLOCK + "Unlock layout" : LOCK + "Lock layout");
            lock.title = S.locked ? "Allow the layout to be moved and re-arranged again" : "Save this arrangement for everyone and stop it being moved or re-arranged";
          }
          if (edit) { edit.disabled = S.locked; edit.classList.toggle("pri", customising); edit.textContent = customising ? "Done" : "Customise"; }
          if (hooks.relayout) { hooks.relayout.disabled = S.locked; hooks.relayout.title = S.locked ? "The layout is locked" : "Lay the map out again"; }
          note(describe());
        }
        api.onChange(render);
        render();
      },
    };
    return api;
  }

  // A small panel for one node's label and icon (network map, admins, while customising).
  function editor(host, opts) {
    host.querySelector(".map-editor")?.remove();
    const box = document.createElement("div");
    box.className = "map-editor";
    box.style.cssText = "position:absolute;z-index:4;width:250px;background:#0d1b2a;border:1px solid #2a4560;border-radius:10px;padding:12px;color:#e3edf6;font-size:13px;box-shadow:0 8px 30px #0008";
    const icons = opts.icons.map(i => `<option value="${i}"${i === opts.icon ? " selected" : ""}>${i === "Wireless" ? "Access point" : i === "Storage" ? "Storage / NAS" : i}</option>`).join("");
    box.innerHTML = `<div style="font-weight:600;margin-bottom:8px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></div>
      <label style="display:block;margin-bottom:8px;color:#a9bccd">Label on the map<input data-f="label" maxlength="60" style="width:100%;margin-top:3px"></label>
      <label style="display:block;margin-bottom:10px;color:#a9bccd">Icon<select data-f="icon" style="width:100%;margin-top:3px"><option value="">Automatic (${opts.autoIcon})</option>${icons}</select></label>
      <div style="display:flex;gap:6px;flex-wrap:wrap"><button class="btn sm pri" data-f="save" type="button">Save</button><button class="btn sm" data-f="clear" type="button">Use defaults</button><button class="btn sm" data-f="close" type="button">Cancel</button></div>`;
    box.firstElementChild.textContent = opts.name;
    const label = box.querySelector('[data-f="label"]'), icon = box.querySelector('[data-f="icon"]');
    label.value = opts.label || ""; label.placeholder = opts.name;
    const close = () => box.remove();
    box.querySelector('[data-f="close"]').addEventListener("click", close);
    box.querySelector('[data-f="save"]').addEventListener("click", async () => { if (await opts.save(label.value.trim(), icon.value)) close(); });
    box.querySelector('[data-f="clear"]').addEventListener("click", async () => { if (await opts.save("", "")) close(); });
    box.addEventListener("pointerdown", e => e.stopPropagation());
    box.addEventListener("keydown", e => { if (e.key === "Escape") close(); if (e.key === "Enter" && e.target.tagName === "INPUT") box.querySelector('[data-f="save"]').click(); });
    host.append(box);
    const hw = host.clientWidth, hh = host.clientHeight;
    box.style.left = Math.max(8, Math.min(hw - 258, opts.x + 20)) + "px";
    box.style.top = Math.max(8, Math.min(hh - box.offsetHeight - 8, opts.y - 30)) + "px";
    label.focus();
    return box;
  }

  return { create, editor };
})();
