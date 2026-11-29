"""Starlink on the server side: alert rules, the Starlink ISP box on the map and speed tests, and the dish controls.

The poller reads the dish (``linkwatch.integrations.starlink``) and the last sync lands in ``Integration.data``. From
there:

* alerts: ``starlink_obstruction``, ``starlink_drops`` and ``starlink_latency`` each open once their condition holds
  for the rule's poll count. An outage marks the dish device down (the usual *Device down* alert) and a dish alert
  such as thermal throttling marks it as a warning (*Platform reports a problem*);
* the map and Speed tests: the ISP the integration names (``isp_name``, "Starlink Satellite" by default; blank
  matches any ISP called Starlink) gets the dish's live state, latency, drops and obstruction;
* actions: reboot and stow go to the dish through the integration's poller (``Hub.call_sync`` -> poller ``rpc`` ->
  ``Starlink.action``), with the same rails as the NAS and Hypervisors pages: admins only, *Allow control actions*
  ticked (checked here and again on the poller), confirmed, and written to the audit and event logs.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

from fastapi import APIRouter, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..integrations.starlink import ACTIONS
from . import events
from .app import flash
from .gateway import RpcError, outdated_poller_message
from .models import Integration
from .users import audit
from .web import back, st

router = APIRouter(include_in_schema=False)
ALERT_KEYS = ("starlink_obstruction", "starlink_drops", "starlink_latency")
DEFAULTS = {"starlink_obstruction": 2.0, "starlink_drops": 5.0, "starlink_latency": 100.0}


# ------------------------------------------------------------------ alerts
def evaluate(alerter, integ: Integration, data: dict, device=None) -> None:
    dish = data.get("dish") or {}
    hist = data.get("history") or {}
    ref = f"starlink:{integ.id}"
    online = bool(dish.get("online"))

    def check(key: str, value: float | None, title: str, unit: str, what: str) -> None:
        rule = alerter.rule(key)
        if rule is None:
            alerter.set(key, ref, False)
            return
        thr = rule.threshold if rule.threshold is not None else DEFAULTS[key]
        bad = online and value is not None and value > thr
        old = alerter.pending().get((key, ref), 0)
        hits = old + 1 if bad else 0
        if hits != old:
            alerter.set_pending(key, ref, hits)
        alerter.set(key, ref, bad and hits >= max(1, rule.polls), f"{title}: {integ.name}",
                    f"{what} {value:.1f}{unit} (threshold {thr:g}{unit})" if value is not None else None, device)

    drop = hist.get("drop_pct") if hist.get("drop_pct") is not None else dish.get("drop_pct")
    latency = hist.get("latency_ms") if hist.get("latency_ms") is not None else dish.get("latency_ms")
    check("starlink_obstruction", dish.get("obstructed_pct"), "Starlink obstructed", "%", "Sky obstructed")
    check("starlink_drops", drop, "Starlink dropping packets", "%",
          "Ping drops over the last 15 minutes" if hist.get("drop_pct") is not None else "Ping drops")
    check("starlink_latency", latency, "Starlink latency high", " ms",
          "Average latency over the last 15 minutes" if hist.get("latency_ms") is not None else "Latency")


# ------------------------------------------------------------------ the map and speed tests
def _matches(isp_name: str, configured: str) -> bool:
    a = (isp_name or "").strip().lower()
    if not a:
        return False
    c = (configured or "").strip().lower()
    return a == c if c else "starlink" in a


def summary(integ: Integration) -> dict[str, Any]:
    data = integ.data or {}
    dish = data.get("dish") or {}
    hist = data.get("history") or {}
    drop = hist.get("drop_pct") if hist.get("drop_pct") is not None else dish.get("drop_pct")
    latency = dish.get("latency_ms") if dish.get("latency_ms") is not None else hist.get("latency_ms")
    warn = [a["label"] for a in dish.get("alerts") or [] if a.get("warn")]
    if integ.status == "error":
        state, status = "Dish not answering", "unknown"
    elif not dish:
        state, status = "No data yet", "unknown"
    elif not dish.get("online"):
        state, status = f"Offline: {dish.get('outage_cause') or 'unknown'}", "down"
    else:
        state, status = "Online", "warn" if warn else "up"
    bits = []
    if dish.get("online"):
        if latency is not None:
            bits.append(f"{latency:.0f} ms")
        if drop is not None:
            bits.append(f"{drop:.1f}% drops")
    line = " · ".join(bits) if bits else state
    return {"id": integ.id, "name": integ.name, "href": f"/integrations/{integ.id}/overview", "status": status,
            "state": state, "line": line, "latency_ms": latency, "drop_pct": drop,
            "obstructed_pct": dish.get("obstructed_pct"), "down_bps": dish.get("down_bps"), "up_bps": dish.get("up_bps"),
            "alerts": warn, "software": dish.get("software"), "ts": data.get("ts")}


def integrations(s: Session) -> list[Integration]:
    return list(s.scalars(select(Integration).where(Integration.kind == "starlink", Integration.enabled.is_(True))
                          .order_by(Integration.id)))


def for_isps(s: Session, names: list[str]) -> dict[str, dict]:
    """ISP name -> the summary of the Starlink integration that feeds it, for each name one matches."""
    rows = integrations(s)
    if not rows:
        return {}
    out: dict[str, dict] = {}
    for name in names:
        hit = next((i for i in rows if _matches(name, str((i.data or {}).get("isp") or ""))), None)
        if hit is None:      # an integration that never synced has no isp in its data yet: fall back to "Starlink" names
            hit = next((i for i in rows if not i.data and _matches(name, "")), None)
        if hit is not None:
            out[name] = summary(hit)
    return out


def tooltip(info: dict) -> str:
    bits = [info["state"]]
    if info.get("latency_ms") is not None:
        bits.append(f"latency {info['latency_ms']:.0f} ms")
    if info.get("drop_pct") is not None:
        bits.append(f"drops {info['drop_pct']:.1f}%")
    if info.get("obstructed_pct") is not None:
        bits.append(f"obstructed {info['obstructed_pct']:.1f}%")
    return ", ".join(bits) + (f"\nDish alerts: {', '.join(info['alerts'])}" if info.get("alerts") else "")


def map_slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


# ------------------------------------------------------------------ actions
def _user(request: Request):
    return getattr(request.state, "user", None)


def _ip(request: Request) -> str | None:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


def _load(request: Request, iid: int) -> dict | None:
    state = st(request)
    with state.db.session() as s:
        integ = s.get(Integration, iid, options=[selectinload(Integration.poller)])
        if integ is None or integ.kind != "starlink":
            return None
        cfg = state.vault.open(integ.config_enc)
        return {"id": integ.id, "name": integ.name, "poller_id": integ.poller_id,
                "poller_name": integ.poller.name if integ.poller else None,
                "features": list(integ.poller.features or []) if integ.poller else [],
                "connected": bool(integ.poller_id and integ.poller_id in state.hub.conns),
                "control": bool(cfg.get("allow_control")), "router": bool(str(cfg.get("router_host") or "").strip())}


def control_problem(info: dict) -> str | None:
    if not info["poller_id"]:
        return "No poller is assigned to this integration."
    if not info["connected"]:
        return f"Poller {info['poller_name']} is not connected, so the dish can't be reached right now."
    if "rpc" not in info["features"]:
        return outdated_poller_message(info["poller_name"] or "the poller", "Starlink actions")
    return None


@router.post("/integrations/{iid}/starlink/action")
async def action(request: Request, iid: int):
    form = await request.form()
    name = str(form.get("action") or "")
    back_to = f"/integrations/{iid}/overview"
    user = _user(request)
    if user is None or user.role != "admin":
        flash(request, "Only admins can control the dish.", "warn")
        return back(back_to)
    act = ACTIONS.get(name)
    info = await asyncio.to_thread(_load, request, iid)
    if info is None or act is None:
        flash(request, "Unknown Starlink integration or action.", "bad")
        return back(back_to if info else "/integrations")
    problem = None
    if not info["control"]:
        problem = "Control actions are turned off for this dish. Tick “Allow control actions” in its settings first."
    elif act.target == "router" and not info["router"]:
        problem = "No Starlink router address is set on this integration."
    elif act.confirm == "yes" and form.get("confirm") != "yes":
        problem = f"{act.label} needs confirming. Use the button again and confirm in the dialog."
    elif act.confirm == "typed" and str(form.get("confirm_text") or "").strip() != info["name"]:
        problem = f"To {act.label.lower()}, type {info['name']} in the confirmation box."
    else:
        problem = control_problem(info)
    if problem:
        flash(request, problem, "warn")
        return back(back_to)

    def log_it(ok: bool, msg: str) -> None:
        with st(request).db.session() as s:
            audit(s, user.username, _ip(request), f"Starlink: {act.label.lower()}" if ok else f"Starlink {act.label.lower()} failed",
                  f"{info['name']}: {msg}")
            events.log(s, "integration", f"{user.username}: {act.label} ({info['name']}){'' if ok else ' failed'}: {msg}",
                       "info" if ok else "warn", username=user.username)

    payload = {"op": "integration_action", "integration_id": iid, "action": name, "params": {}, "refresh": True}
    try:
        result = await asyncio.to_thread(st(request).hub.call_sync, info["poller_id"], payload, 45.0)
    except RpcError as exc:
        await asyncio.to_thread(log_it, False, str(exc))
        flash(request, f"{act.label} failed: {exc}", "bad")
        return back(back_to)
    await asyncio.to_thread(log_it, True, result.get("message") or "done")
    flash(request, result.get("message") or f"{act.label} sent.")
    return back(back_to)
