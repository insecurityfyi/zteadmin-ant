"""Speed test pages: results by ISP with history, per-poller settings, "Run now", and the chart data."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from . import events, speedtest
from .isp import parse_ranges, ranges as isp_ranges
from .db import set_setting
from .models import Poller, SpeedTest
from .web import _who, back, flash, render, st

router = APIRouter(include_in_schema=False)


def _safe_next(url: str | None, default: str = "/speedtests") -> str:
    url = str(url or "")
    return url if url.startswith("/") and not url.startswith("//") else default


def _when(v) -> datetime | None:
    try:
        return datetime.fromisoformat(str(v)) if v else None
    except ValueError:
        return None


@router.get("/speedtests", response_class=HTMLResponse)
def speedtest_page(request: Request, poller: int = -1, edit: int = 0):
    hub = st(request).hub
    try:
        with st(request).db.session() as s:
            speedtest.relabel(s, budget=4)          # retry results still without a provider, a few lookups at a time
    except Exception:  # noqa: BLE001 - the page must still open
        pass
    with st(request).db.session() as s:
        labels, unlabelled = speedtest.labels_text(s), speedtest.unlabelled(s)
        source = speedtest.source_poller(s)
        poller = speedtest.effective_poller(s, poller) or 0
        pollers = list(s.scalars(select(Poller).where(Poller.revoked.is_(False)).order_by(Poller.name)))
        isps = speedtest.isp_summary(s, poller or None, days=90)
        q = select(SpeedTest).order_by(SpeedTest.ts.desc()).limit(30)
        if poller:
            q = q.where(SpeedTest.poller_id == poller)
        history = s.scalars(q).all()
        cards = []
        for p in pollers:
            cfg = speedtest.settings(p)
            used = speedtest.month_usage(s, p.id)
            lanes = []
            for ln in cfg["lanes"]:
                key = speedtest.lane_key(ln)
                per = speedtest.avg_bytes(s, p.id, key)
                last = s.scalar(select(SpeedTest).where(SpeedTest.poller_id == p.id, SpeedTest.lane == key)
                                .order_by(SpeedTest.ts.desc()).limit(1))
                cap = int(float(ln["cap_gb"]) * 1e9) if ln.get("cap_gb") else None
                lanes.append({**ln, "key": key, "used": used.get(key, 0), "cap": cap, "per_test": per,
                              "projected": speedtest.projection(cfg, ln, per), "last": last,
                              "blocked": bool(cap and used.get(key, 0) >= cap)})
            cards.append({"p": p, "cfg": cfg, "lanes": lanes, "online": p.id in hub.conns,
                          "supported": "speedtest" in (p.features or []),
                          "ifaces_ok": "st_ifaces" in (p.features or []), "probed_at": _when((p.interfaces or {}).get("probed_at")),
                          "seen": p.last_seen is not None})
        names = {p.id: p.name for p in s.scalars(select(Poller))}
        s.expunge_all()
    from .gateway import update_command
    return render(request, "speedtests.html", {
        "pollers": pollers, "cards": cards, "isps": isps, "history": history, "names": names, "chosen": poller,
        "edit": edit, "intervals": speedtest.INTERVALS, "jitters": speedtest.JITTERS, "durations": speedtest.DURATIONS,
        "max_lanes": speedtest.MAX_LANES, "cycles": speedtest.CYCLES, "source": source, "metrics": speedtest.METRICS, "update_cmd": update_command(),
        "labels": labels, "unlabelled": unlabelled})


@router.post("/speedtests/labels")
async def speedtest_labels(request: Request):
    """Save the provider labels (IP ranges and AS numbers) and label every stored result again."""
    form = await request.form()
    ranges, asns, bad = speedtest.parse_labels(str(form.get("labels") or ""))
    if bad:
        flash(request, "These lines aren't 'IP or range = name' or 'AS number = name': " + "; ".join(bad[:5]), "warn")
        return back("/speedtests#labels")
    return _save_labels(request, ranges, asns)


@router.post("/speedtests/labels/add")
async def speedtest_label_add(request: Request):
    """Quick label from the table of automatically labelled addresses: one address, or its whole network."""
    form = await request.form()
    name = str(form.get("isp") or "").strip()[:80]
    target = str(form.get("target") or "").strip()
    if not name or not target:
        flash(request, "Type a provider name first.", "warn")
        return back("/speedtests#labels")
    with st(request).db.session() as s:
        ranges = [r for r in isp_ranges(s)]
        asns = [{"asn": a, "isp": n} for a, n in speedtest.asn_labels(s).items()]
    if target.upper().startswith("AS") and target[2:].isdigit():
        asns = [a for a in asns if a["asn"] != int(target[2:])] + [{"asn": int(target[2:]), "isp": name}]
    else:
        got, bad = parse_ranges(f"{target} = {name}")
        if bad or not got:
            flash(request, f"{target} isn't an IP address or range.", "warn")
            return back("/speedtests#labels")
        ranges = [r for r in ranges if r["cidr"] != got[0]["cidr"]] + got
    return _save_labels(request, ranges, asns)


def _save_labels(request: Request, ranges: list[dict], asns: list[dict]):
    with st(request).db.session() as s:
        speedtest.save_labels(s, ranges, asns)
        changed = speedtest.relabel(s, budget=10, only_unknown=False)
        events.log(s, "config", f"Provider labels changed by {_who(request)}", "info", username=_who(request))
    flash(request, f"Provider labels saved. {changed} result{'s' if changed != 1 else ''} relabelled.")
    return back("/speedtests#labels")


@router.post("/speedtests/relabel")
def speedtest_relabel(request: Request):
    with st(request).db.session() as s:
        changed = speedtest.relabel(s, budget=20, only_unknown=False)
    flash(request, f"Looked up the providers again. {changed} result{'s' if changed != 1 else ''} changed.")
    return back("/speedtests#labels")


@router.post("/speedtests/{poller_id}/settings")
async def speedtest_save(request: Request, poller_id: int):
    form = await request.form()
    cfg, problems = speedtest.read_form(form)
    if problems:
        for msg in problems:
            flash(request, msg, "warn")
        return back(f"/speedtests?edit={poller_id}#poller-{poller_id}")
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is None or p.revoked:
            raise HTTPException(404, "No such poller")
        p.speedtest = cfg
        name = p.name
        what = (f"every {cfg['interval_h']}h on {len(cfg['lanes'])} lane{'s' if len(cfg['lanes']) != 1 else ''}"
                if cfg["enabled"] else "off")
        events.log(s, "config", f"Speed tests on poller {name} set to {what} by {_who(request)}", "info", username=_who(request))
    st(request).hub.push_config_soon(poller_id)
    flash(request, f"Speed test settings for {name} saved." + (" The first scheduled test runs within 15 minutes."
                                                                if cfg["enabled"] else ""))
    return back(f"/speedtests#poller-{poller_id}")


@router.post("/speedtests/{poller_id}/detect")
async def speedtest_detect(request: Request, poller_id: int):
    """Ask the poller for its interfaces and where each one reaches the internet, then name the ISP of each."""
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is None or p.revoked:
            raise HTTPException(404, "No such poller")
        name, ok = p.name, "st_ifaces" in (p.features or [])
    if not ok:
        flash(request, f"Update {name} first: its image can't list its interfaces yet.", "warn")
        return back(f"/speedtests#poller-{poller_id}")
    got = await st(request).hub.detect_interfaces(poller_id)
    if got.get("error"):
        flash(request, f"{name}: {got['error']}", "warn")
    else:
        rows = got.get("interfaces") or []
        found = [f"{r['name']} = {r.get('isp') or r.get('public_ip') or 'no internet'}" for r in rows]
        flash(request, f"{name}: " + ("; ".join(found) if found else "no interfaces found") + ".")
    return back(f"/speedtests#ifaces-{poller_id}")


@router.post("/speedtests/{poller_id}/interfaces")
async def speedtest_use_interfaces(request: Request, poller_id: int):
    """Make the ticked interfaces this poller's lanes, with the ISP names typed beside them."""
    form = await request.form()
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is None or p.revoked:
            raise HTTPException(404, "No such poller")
        known = {i.get("name") for i in (p.interfaces or {}).get("list") or [] if isinstance(i, dict)}
        picks = []
        for name in form.getlist("use"):
            name = str(name)
            if name in known and speedtest.IFNAME.match(name):
                picks.append((name, str(form.get(f"isp_{name}") or "").strip()))
        if not picks:
            flash(request, "Tick at least one interface to test.", "warn")
            return back(f"/speedtests#ifaces-{poller_id}")
        if len(picks) > speedtest.MAX_LANES:
            flash(request, f"A poller tests up to {speedtest.MAX_LANES} lanes. Only the first {speedtest.MAX_LANES} were kept.", "warn")
        cfg = speedtest.lanes_from_interfaces(speedtest.settings(p), picks)
        cfg["enabled"] = form.get("enable") is not None
        p.speedtest = cfg
        name = p.name
        source = form.get("source") is not None
        if source:
            set_setting(s, speedtest.SOURCE_SETTING, str(p.id))
        elif speedtest.source_poller(s) == p.id:
            set_setting(s, speedtest.SOURCE_SETTING, "")
        lanes = ", ".join(f"{n} ({i or 'detect'})" for n, i in picks[:speedtest.MAX_LANES])
        events.log(s, "config", f"Speed test lanes on poller {name} set to {lanes}"
                                f"{', source of truth' if source else ''} by {_who(request)}", "info", username=_who(request))
    st(request).hub.push_config_soon(poller_id)
    turns = len(cfg["lanes"]) > 1
    flash(request, f"{name} now tests {lanes}{', taking turns' if turns else ''}."
                   + (" It is the source of truth for speed tests." if source else "")
                   + ("" if cfg["enabled"] else " Scheduled tests are off; use Run now, or tick Run on a schedule."))
    return back(f"/speedtests#poller-{poller_id}")


@router.post("/speedtests/run")
async def speedtest_run(request: Request):
    """Run now: one poller (and optionally one lane), or every poller that can run speed tests."""
    form = await request.form()
    nxt = _safe_next(form.get("next"))
    pid = int(form.get("poller_id") or 0) if str(form.get("poller_id") or "").isdigit() else 0
    lane = str(form.get("lane") or "").strip()[:64] or None
    hub = st(request).hub
    with st(request).db.session() as s:
        q = select(Poller).where(Poller.revoked.is_(False))
        if pid:
            q = q.where(Poller.id == pid)
        targets = [(p.id, p.name, "speedtest" in (p.features or []), speedtest.poller_config(s, p))
                   for p in s.scalars(q)]
    sent, old, capped, offline, paused = [], [], [], [], []
    for p_id, name, ok, cfg in targets:
        if not ok:
            old.append(name)
            continue
        lanes = [ln for ln in cfg["lanes"] if lane is None or ln["key"] == lane]
        if lane is not None and not lanes:
            paused.append(name)
            continue
        if lanes and all(ln.get("blocked") for ln in lanes):
            capped.append(name)
            continue
        if hub.send_soon(p_id, {"type": "speedtest_now", "lane": lane}):
            sent.append(name)
        else:
            offline.append(name)
    if sent:
        flash(request, f"Speed test started on {', '.join(sent)}. Results arrive in about a minute; refresh to see them.")
    if capped:
        flash(request, f"{', '.join(capped)}: this month's data cap is used up, so no test was started.", "warn")
    if old:
        flash(request, f"{', '.join(old)} can't run speed tests yet. Update the poller first.", "warn")
    if paused:
        flash(request, f"That lane is paused on {', '.join(paused)}. Un-pause it in the poller's speed test settings first.", "warn")
    if offline:
        flash(request, f"{', '.join(offline)} {'is' if len(offline) == 1 else 'are'} not connected right now.", "warn")
    if not targets:
        flash(request, "There is no poller to run a speed test on.", "warn")
    return back(nxt)


@router.get("/ui/metrics/speedtest", include_in_schema=False)
def speedtest_series(request: Request, metric: str = "download", range: str = "7d", poller: int = -1):
    with st(request).db.session() as s:
        return speedtest.series(s, metric, range, speedtest.effective_poller(s, poller))


@router.post("/speedtests/source")
async def speedtest_source(request: Request):
    """Choose the poller whose results the dashboard widget and this page show by default."""
    form = await request.form()
    raw = str(form.get("poller_id") or "")
    with st(request).db.session() as s:
        p = s.get(Poller, int(raw)) if raw.isdigit() else None
        set_setting(s, speedtest.SOURCE_SETTING, str(p.id) if p else "")
        events.log(s, "config", f"Speed test source of truth set to {p.name if p else 'every poller'} by {_who(request)}",
                   "info", username=_who(request))
        msg = f"{p.name} is now the source of truth for speed tests." if p else "Speed test results now come from every poller."
    flash(request, msg)
    return back("/speedtests")
