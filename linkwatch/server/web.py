"""HTML pages."""
from __future__ import annotations

import asyncio
import csv
import io
from datetime import timedelta
from typing import Any

import httpx
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from ..common.discovery import TargetError, expand_targets
from .discovery import AUTO_ADD, DEVICE_TYPES, PING_ONLY, ping_only_mode, SCHEDULES, add_from_job, discovered_host, in_order, move_profile, ordered_profiles, run_rule, start_job
from ..integrations import REGISTRY, IntegrationError, build
from .app import flash
from .db import get_setting, set_setting
from . import fingerprint, geoip, georules, groups, isp, poller_cmds
from .models import (
    Alert,
    AlertRule,
    ApiKey,
    Device,
    DiscoveryJob,
    DiscoveryRule,
    EnrollToken,
    Event,
    Neighbor,
    Sensor,
    Integration,
    Poller,
    PollerGroup,
    Port,
    SnmpProfile,
    Transport,
    utcnow,
)
from .ingest import site_by_name
from .notify import KINDS as TRANSPORT_KINDS
from .notify import send_one
from .access import MODES as ACCESS_MODES, access_for
from .alerts import AlertEvent
from . import events
from .security import mask, new_secret, sha256
from .snmp_attach import SNMP_AUTH, SNMP_PRIV, read_snmp_creds
from .themes import layout_for, theme_for

router = APIRouter(include_in_schema=False)


def st(request: Request):
    return request.app.state.lw


SECTIONS = {"dashboard": "overview", "eventlog": "overview", "devices": "devices", "device": "devices", "discovery": "devices",
            "ports": "ports", "port": "ports", "probes": "paths", "probe": "paths", "speedtests": "speed", "health": "health", "alerts": "alerts", "map": "map",
            "integrations": "integrations", "integration": "integrations", "unifi": "integrations", "wireless": "wireless",
            "hypervisors": "hypervisors", "hv": "hypervisors", "nas": "nas",
            "pollers": "admin", "settings": "admin", "admin": "admin", "account": "admin", "oids": "health", "oid": "health",
            "mib": "health", "logs": "logs", "assistant": "assistant"}


def render(request: Request, name: str, ctx: dict[str, Any] | None = None, status_code: int = 200) -> HTMLResponse:
    ctx = dict(ctx or {})
    ctx["flashes"] = request.session.pop("flash", [])
    ctx["nav"] = name.split(".")[0].split("_")[0]
    ctx.setdefault("section", SECTIONS.get(ctx["nav"], ""))
    with st(request).db.session() as s:
        ctx["open_alerts"] = s.scalar(select(func.count(Alert.id)).where(Alert.state == "open")) or 0
        ctx["nav_types"] = s.execute(select(Device.type, func.count(Device.id)).group_by(Device.type).order_by(Device.type)).all()
        ctx["nav_down"] = s.scalar(select(func.count(Device.id)).where(Device.status == "down", Device.disabled.is_(False))) or 0
        ctx["theme"] = theme_for(s, getattr(request.state, "user", None))
        ctx["layout"] = layout_for(s, getattr(request.state, "user", None), ctx["theme"])
        ctx["pollers_total"] = s.scalar(select(func.count(Poller.id)).where(Poller.revoked.is_(False))) or 0
        ctx["nav_integrations"] = s.execute(select(Integration.id, Integration.name, Integration.kind, Integration.status,
                                                   Integration.enabled).order_by(Integration.name)).all()
        from .assistant import Settings as AssistantSettings
        ai = AssistantSettings.load(s, st(request).vault)
        ctx["nav_ai"] = ai.ready and ai.allowed(getattr(request.state, "user", None))
    ctx["pollers_connected"] = len(st(request).hub.conns)
    ctx["me"] = getattr(request.state, "user", None)
    return st(request).templates.TemplateResponse(request, name, ctx, status_code=status_code)


def _who(request: Request) -> str:
    user = getattr(request.state, "user", None)
    return user.username if user else "someone"


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def push_poller(request: Request, poller_id: int | None) -> None:
    st(request).hub.push_config_soon(poller_id)


def poller_groups(s) -> list[dict[str, Any]]:
    """Poller groups for the poller pickers: id, name and member names."""
    out = []
    for g in s.scalars(select(PollerGroup).order_by(PollerGroup.name)):
        out.append({"id": g.id, "name": g.name, "members": [p.name for p in groups.members(s, g.id)]})
    return out


# ------------------------------------------------------------------ devices
@router.get("/devices", response_class=HTMLResponse)
def devices(request: Request, q: str = "", status: str = "", type: str = "", site: str = "", source: str = ""):
    with st(request).db.session() as s:
        query = select(Device).options(selectinload(Device.site), selectinload(Device.poller)).order_by(Device.hostname)
        if q:
            like = f"%{q}%"
            query = query.where(or_(Device.hostname.ilike(like), Device.ip.ilike(like), Device.platform.ilike(like),
                                    Device.serial.ilike(like), Device.sys_name.ilike(like)))
        if status:
            query = query.where(Device.status == status)
        if type:
            query = query.where(Device.type == type)
        if source:
            query = query.where(Device.source == source)
        rows = s.scalars(query).all()
        if site:
            rows = [d for d in rows if (d.site.name if d.site else "") == site]
        types = sorted({t for t in s.scalars(select(Device.type).distinct()) if t})
        from .models import Site
        site_names = sorted(n for n in s.scalars(select(Site.name)))
        total = s.scalar(select(func.count(Device.id))) or 0
        sources = sorted({x for x in s.scalars(select(Device.source).distinct()) if x})
    return render(request, "devices.html", {"devices": rows, "q": q, "status": status, "type": type, "site": site,
                                            "types": types, "site_names": site_names, "total": total,
                                            "source": source, "sources": sources})


@router.post("/devices/bulk")
async def devices_bulk(request: Request):
    """Disable, enable or delete the ticked devices."""
    form = await request.form()
    action = str(form.get("action") or "")
    ids = [int(v) for v in form.getlist("device_id") if str(v).isdigit()]
    if action == "add_snmp" and ids:
        return back("/devices/add-snmp?ids=" + ",".join(str(i) for i in ids))
    if action not in ("disable", "enable", "delete") or not ids:
        flash(request, "Tick some devices and choose what to do with them.", "warn")
        return back(str(form.get("back") or "/devices"))
    pollers: set[int | None] = set()
    with st(request).db.session() as s:
        devs = s.scalars(select(Device).where(Device.id.in_(ids))).all()
        for d in devs:
            pollers.add(d.poller_id)
            if action == "delete":
                events.log(s, "config", f"Device {d.hostname} deleted by {_who(request)}", "info", username=_who(request))
                s.delete(d)
            else:
                d.disabled = action == "disable"
                if d.disabled:
                    d.status, d.status_reason = "off", "Disabled"
                    for a in s.scalars(select(Alert).where(Alert.device_id == d.id, Alert.state.in_(("open", "ack")))):
                        a.state, a.resolved_at = "resolved", utcnow()
                elif d.status == "off":
                    d.status, d.status_reason = "unknown", None
                events.log(s, "config", f"Device {'disabled' if d.disabled else 'enabled'} by {_who(request)}", "info", d,
                           username=_who(request))
        n = len(devs)
    for pid in pollers:
        push_poller(request, pid)
    flash(request, f"{ {'disable': 'Disabled', 'enable': 'Enabled', 'delete': 'Deleted'}[action] } {n} device{'s' if n != 1 else ''}.")
    return back(str(form.get("back") or "/devices") if str(form.get("back") or "").startswith("/") else "/devices")


def _device_form_ctx(s, device: Device | None = None) -> dict[str, Any]:
    from .models import Site
    return {"device": device, "pollers": s.scalars(select(Poller).where(Poller.revoked.is_(False)).order_by(Poller.name)).all(),
            "poller_groups": poller_groups(s), "poller_choice": groups.choice(device),
            "profiles": s.scalars(select(SnmpProfile).order_by(SnmpProfile.name)).all(),
            "site_names": sorted(s.scalars(select(Site.name))), "types": DEVICE_TYPES, "access_modes": ACCESS_MODES,
            "access": access_for(device) if device else None}


def _apply_access(d: Device, form) -> None:
    mode = form.get("access")
    if mode in ACCESS_MODES:
        d.access = None if mode == "auto" else mode


@router.get("/devices/new", response_class=HTMLResponse)
def device_new(request: Request):
    with st(request).db.session() as s:
        ctx = _device_form_ctx(s)
    return render(request, "device_form.html", ctx)


def _apply_device_form(s, d: Device, form, hub=None) -> str | None:
    hostname, ip = (form.get("hostname") or "").strip(), (form.get("ip") or "").strip()
    if not hostname or not ip:
        return "Hostname and IP address are required."
    d.hostname, d.ip = hostname[:255], ip[:255]
    d.type = form.get("type") or "Network"
    site = site_by_name(s, form.get("site"))
    d.site_id = site.id if site else None
    group_err = groups.assign(s, hub, d, form.get("poller_id"))
    d.snmp_profile_id = int(form["snmp_profile_id"]) if form.get("snmp_profile_id") else None
    d.ping = form.get("ping") == "on"
    d.disabled = form.get("disabled") == "on"
    if d.source in ("snmp", "ping"):
        d.source = "snmp" if d.snmp_profile_id else "ping"
    if group_err:
        return group_err
    if not d.poller_id:
        return "Pick the poller that can reach this device."
    if not d.snmp_profile_id and not d.ping:
        return "Turn on ping or choose SNMP credentials, otherwise there is nothing to poll."
    return None


@router.post("/devices/new")
async def device_create(request: Request):
    form = await request.form()
    with st(request).db.session() as s:
        d = Device(source="snmp", extra={})
        _apply_access(d, form)
        err = _apply_device_form(s, d, form, st(request).hub)
        if err:
            ctx = _device_form_ctx(s)
            ctx.update(error=err, form=form)
            s.rollback()
            return render(request, "device_form.html", ctx, 400)
        s.add(d)
        s.flush()
        dev_id, poller_id, group_id = d.id, d.poller_id, d.group_id
        events.log(s, "config", f"Device added by {_who(request)}", "info", d, username=_who(request))
    push_poller(request, poller_id)
    if group_id:
        await asyncio.to_thread(st(request).hub.regroup, group_id)
    flash(request, "Device added. It is polled on the next cycle; use Poll now to check it right away.")
    return back(f"/devices/{dev_id}")


@router.get("/devices/import", response_class=HTMLResponse)
def device_import_page(request: Request):
    with st(request).db.session() as s:
        ctx = _device_form_ctx(s)
    return render(request, "device_import.html", ctx)


@router.post("/devices/import")
async def device_import(request: Request, file: UploadFile = File(...), poller_id: str = Form(...),
                        snmp_profile_id: str = Form("")):
    raw = (await file.read(5_000_000)).decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(raw))
    added = skipped = 0
    with st(request).db.session() as s:
        target = Device()
        err = groups.assign(s, st(request).hub, target, poller_id)
        if err or not target.poller_id:
            flash(request, err or "Choose a poller or poller group for these devices.", "warn")
            return back("/devices/import")
        poller_id, group_id = target.poller_id, target.group_id
        profiles = {p.name.lower(): p.id for p in s.scalars(select(SnmpProfile))}
        existing = set(s.scalars(select(Device.ip)))
        for row in reader:
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            ip, host = row.get("ip"), row.get("hostname") or row.get("ip")
            if not ip or ip in existing:
                skipped += 1
                continue
            prof = profiles.get(row.get("snmp_profile", "").lower()) or (int(snmp_profile_id) if snmp_profile_id else None)
            site = site_by_name(s, row.get("site"))
            s.add(Device(hostname=host[:255], ip=ip[:255], type=row.get("type") or "Network", site_id=site.id if site else None,
                         poller_id=poller_id, group_id=group_id, snmp_profile_id=prof, ping=True,
                         source="snmp" if prof else "ping", extra={}))
            existing.add(ip)
            added += 1
    push_poller(request, poller_id)
    if group_id:
        await asyncio.to_thread(st(request).hub.regroup, group_id)     # share them out across the group
    flash(request, f"Imported {added} devices" + (f", skipped {skipped} (missing IP or already present)" if skipped else "") + ".")
    return back("/devices")


# ------------------------------------------------------------------ discovery
def _discovery_ctx(s) -> dict[str, Any]:
    ctx = _device_form_ctx(s)
    ctx["profiles"] = ordered_profiles(s)
    ctx |= {"schedules": SCHEDULES, "auto_add_modes": AUTO_ADD, "ping_only_modes": PING_ONLY, "ping_only": ping_only_mode(s),
            "ping_only_devices": s.scalar(select(func.count(Device.id)).where(Device.source == "ping")) or 0}
    return ctx


@router.post("/discovery/ping-only")
async def discovery_ping_only(request: Request):
    form = await request.form()
    mode = str(form.get("mode") or "include")
    with st(request).db.session() as s:
        set_setting(s, "discovery_ping_only", mode if mode in PING_ONLY else "include")
    flash(request, "Discovery now skips hosts that only answer ping." if mode == "skip"
          else "Discovery lists hosts that only answer ping again.")
    return back("/discovery#ping-only")


@router.get("/discovery", response_class=HTMLResponse)
def discovery_page(request: Request):
    with st(request).db.session() as s:
        ctx = _discovery_ctx(s)
        ctx["jobs"] = s.scalars(select(DiscoveryJob).options(selectinload(DiscoveryJob.poller), selectinload(DiscoveryJob.rule))
                                .order_by(DiscoveryJob.id.desc()).limit(15)).all()
        ctx["rules"] = s.scalars(select(DiscoveryRule).options(selectinload(DiscoveryRule.poller)).order_by(DiscoveryRule.name)).all()
        names = {p.id: p.name for p in ctx["profiles"]}
    ctx["profile_names"] = names
    ctx["connected"] = set(st(request).hub.conns)
    return render(request, "discovery.html", ctx)


def _int(v, default: int = 0) -> int:
    try:
        return int(v or default)
    except (TypeError, ValueError):
        return default


@router.post("/discovery")
async def discovery_start(request: Request):
    form = await request.form()
    targets = str(form.get("targets") or "").strip()
    poller_id = _int(form.get("poller_id"))
    profile_ids = [int(v) for v in form.getlist("profile_id") if str(v).isdigit()]
    with st(request).db.session() as s:
        if not s.get(Poller, poller_id):
            flash(request, "Choose a poller.", "warn")
            return back("/discovery")
        try:
            job = start_job(st(request), s, poller_id, targets, in_order(s, profile_ids))
        except TargetError as exc:
            flash(request, str(exc), "warn")
            return back("/discovery")
        if job.status == "failed":
            flash(request, "That poller is not connected right now, so the scan could not start.", "warn")
        jid = job.id
    return back(f"/discovery/{jid}")


def _read_rule(form, rule: DiscoveryRule) -> str | None:
    rule.name = str(form.get("name") or "").strip()[:120] or "Saved scan"
    rule.targets = str(form.get("targets") or "").strip()[:5000]
    try:
        expand_targets(rule.targets)
    except TargetError as exc:
        return str(exc)
    rule.poller_id = _int(form.get("poller_id")) or None
    rule.profile_ids = [int(v) for v in form.getlist("profile_id") if str(v).isdigit()]
    hours = _int(form.get("interval_hours"))
    rule.interval_hours = hours if hours in SCHEDULES else 0
    mode = str(form.get("auto_add") or "off")
    rule.auto_add = mode if mode in AUTO_ADD else "off"
    rule.site_name = str(form.get("site_name") or "").strip()[:120] or None
    rule.enabled = form.get("enabled") == "on"
    return None if rule.poller_id else "Choose a poller."


@router.post("/discovery/rules")
async def discovery_rule_create(request: Request):
    form = await request.form()
    rule = DiscoveryRule(profile_ids=[])
    if err := _read_rule(form, rule):
        flash(request, err, "warn")
        return back("/discovery#rules")
    with st(request).db.session() as s:
        s.add(rule)
    flash(request, f"Saved scan '{rule.name}'." + (" It runs on its schedule while the poller is connected." if rule.interval_hours else ""))
    return back("/discovery#rules")


@router.get("/discovery/rules/{rid}", response_class=HTMLResponse)
def discovery_rule_page(request: Request, rid: int):
    with st(request).db.session() as s:
        rule = s.get(DiscoveryRule, rid)
        if rule is None:
            raise HTTPException(404)
        ctx = _discovery_ctx(s)
        ctx["rule"] = rule
        ctx["jobs"] = s.scalars(select(DiscoveryJob).where(DiscoveryJob.rule_id == rid).order_by(DiscoveryJob.id.desc()).limit(10)).all()
    return render(request, "discovery_rule.html", ctx)


@router.post("/discovery/rules/{rid}")
async def discovery_rule_update(request: Request, rid: int):
    form = await request.form()
    with st(request).db.session() as s:
        rule = s.get(DiscoveryRule, rid)
        if rule is None:
            raise HTTPException(404)
        if err := _read_rule(form, rule):
            s.rollback()
            flash(request, err, "warn")
            return back(f"/discovery/rules/{rid}")
        name = rule.name
    flash(request, f"Saved '{name}'.")
    return back("/discovery#rules")


@router.post("/discovery/rules/{rid}/run")
def discovery_rule_run(request: Request, rid: int):
    with st(request).db.session() as s:
        rule = s.get(DiscoveryRule, rid)
        if rule is None:
            raise HTTPException(404)
        job = run_rule(st(request), s, rule)
        if job.status == "failed":
            flash(request, "That scan's poller is not connected right now.", "warn")
        jid = job.id
    return back(f"/discovery/{jid}")


@router.post("/discovery/rules/{rid}/delete")
def discovery_rule_delete(request: Request, rid: int):
    with st(request).db.session() as s:
        rule = s.get(DiscoveryRule, rid)
        if rule is not None:
            s.delete(rule)
    flash(request, "Deleted the saved scan. Devices it added stay.")
    return back("/discovery#rules")


@router.post("/discovery/order")
async def discovery_order(request: Request):
    form = await request.form()
    with st(request).db.session() as s:
        move_profile(s, _int(form.get("profile_id")), str(form.get("dir") or "up"))
    return back("/discovery#order")


@router.get("/discovery/{jid}", response_class=HTMLResponse)
def discovery_job(request: Request, jid: int):
    with st(request).db.session() as s:
        job = s.get(DiscoveryJob, jid, options=[selectinload(DiscoveryJob.poller), selectinload(DiscoveryJob.rule)])
        if job is None:
            raise HTTPException(404)
        ips = [r["ip"] for r in job.results or []]
        known = {ip: did for ip, did in s.execute(select(Device.ip, Device.id).where(Device.ip.in_(ips)))} if ips else {}
        names = {p.id: p.name for p in s.scalars(select(SnmpProfile))}
        seen = fingerprint.mac_by_ip(s)
        rows = [r | {"known": known.get(r["ip"]), "profile": names.get(r.get("profile_id"))} | discovered_host(r, seen)
                for r in job.results or []]
        hidden = 0
        if ping_only_mode(s) == "skip":
            keep = [r for r in rows if r["profile"] or r["known"]]
            hidden, rows = len(rows) - len(keep), keep
        ctx = _device_form_ctx(s)
    ctx |= {"job": job, "rows": rows, "new_count": sum(1 for r in rows if not r["known"]), "hidden_ping_only": hidden}
    return render(request, "discovery_job.html", ctx)


@router.post("/discovery/{jid}/add")
async def discovery_add(request: Request, jid: int):
    form = await request.form()
    chosen = set(form.getlist("ip"))
    with st(request).db.session() as s:
        job = s.get(DiscoveryJob, jid)
        if job is None:
            raise HTTPException(404)
        types = {ip: str(form.get(f"type_{ip}") or "") for ip in chosen}
        added = add_from_job(s, job, chosen, str(form.get("site") or "").strip() or None, types)
        poller_id = job.poller_id
    push_poller(request, poller_id)
    if added:
        await asyncio.to_thread(st(request).hub.regroup)     # share them out if that poller is in a group
    flash(request, f"Added {added} device{'s' if added != 1 else ''}. They are polled on the next cycle." if added else "Nothing new was selected.")
    return back("/devices" if added else f"/discovery/{jid}")


DEVICE_TABS = [("overview", "Overview"), ("graphs", "Graphs"), ("ports", "Ports"), ("health", "Health"),
               ("inventory", "Inventory"), ("neighbours", "Neighbours"), ("hosts", "Hosts"), ("events", "Events"), ("alerts", "Alerts")]
SENSOR_ORDER = ["temperature", "fan", "power", "voltage", "current", "humidity", "frequency", "airflow", "state", "storage",
                "system", "diskio", "custom"]


@router.get("/devices/{device_id}", response_class=HTMLResponse)
def device_detail(request: Request, device_id: int, tab: str = "overview", view: str = "list", kind: str = ""):
    if tab not in dict(DEVICE_TABS):
        tab = "overview"
    with st(request).db.session() as s:
        d = s.get(Device, device_id, options=[selectinload(Device.site), selectinload(Device.poller), selectinload(Device.group),
                                              selectinload(Device.snmp_profile), selectinload(Device.integration),
                                              selectinload(Device.ports)])
        if d is None:
            raise HTTPException(404, "No such device")
        ports = sorted(d.ports, key=lambda p: (-(max(p.in_bps or 0, p.out_bps or 0)), p.ifindex))
        port_counts = {"total": len(ports), "up": sum(1 for p in ports if p.oper == "up"),
                       "down": sum(1 for p in ports if p.admin == "up" and p.oper != "up"),
                       "disabled": sum(1 for p in ports if p.admin != "up"),
                       "errors": sum(1 for p in ports if (p.in_err_rate or 0) + (p.out_err_rate or 0) > 0)}
        dev_alerts = s.scalars(select(Alert).where(Alert.device_id == d.id, Alert.state.in_(("open", "ack")))
                                .order_by(Alert.opened_at.desc())).all()
        ctx: dict[str, Any] = {"d": d, "ports": ports, "port_counts": port_counts, "dev_alerts": dev_alerts, "tab": tab,
                               "tabs": DEVICE_TABS, "view": view, "kind": kind,
                               "connected": d.poller_id in st(request).hub.conns, "access": access_for(d)}
        sensors = sorted(s.scalars(select(Sensor).where(Sensor.device_id == d.id)),
                         key=lambda x: (SENSOR_ORDER.index(x.kind) if x.kind in SENSOR_ORDER else 99, x.name))
        ctx["sensors"] = sensors
        ctx["neighbor_count"] = s.scalar(select(func.count(Neighbor.id)).where(Neighbor.device_id == d.id)) or 0
        if tab == "neighbours":
            ctx["neighbors"] = s.scalars(select(Neighbor).options(selectinload(Neighbor.remote_device), selectinload(Neighbor.port))
                                         .where(Neighbor.device_id == d.id).order_by(Neighbor.local_port)).all()
            ctx["seen_by"] = s.scalars(select(Neighbor).options(selectinload(Neighbor.device))
                                       .where(Neighbor.remote_device_id == d.id)).all()
        extra = d.extra if isinstance(d.extra, dict) else {}
        ctx["host_count"] = len({r.get("mac") for r in (extra.get("fdb") or []) + (extra.get("arp") or []) if isinstance(r, dict)})
        if tab == "hosts":
            ctx["hosts"] = fingerprint.hosts_seen(s, d)
        if tab == "overview":
            ctx["events"] = s.scalars(select(Event).where(Event.device_id == d.id).order_by(Event.id.desc()).limit(10)).all()
        elif tab == "events":
            q = select(Event).where(Event.device_id == d.id)
            if kind:
                q = q.where(Event.kind == kind)
            ctx["events"] = s.scalars(q.order_by(Event.id.desc()).limit(300)).all()
        elif tab == "alerts":
            ctx["alerts"] = s.scalars(select(Alert).where(Alert.device_id == d.id).order_by(Alert.opened_at.desc()).limit(100)).all()
    return render(request, "device.html", ctx)


@router.get("/devices/{device_id}/edit", response_class=HTMLResponse)
def device_edit(request: Request, device_id: int):
    with st(request).db.session() as s:
        d = s.get(Device, device_id, options=[selectinload(Device.site), selectinload(Device.integration)])
        if d is None:
            raise HTTPException(404)
        ctx = _device_form_ctx(s, d)
    return render(request, "device_form.html", ctx)


@router.post("/devices/{device_id}/edit")
async def device_update(request: Request, device_id: int):
    form = await request.form()
    with st(request).db.session() as s:
        d = s.get(Device, device_id)
        if d is None:
            raise HTTPException(404)
        old_poller, old_group = d.poller_id, d.group_id
        _apply_access(d, form)
        if d.source not in ("snmp", "ping"):
            d.disabled = form.get("disabled") == "on"
            site = site_by_name(s, form.get("site"))
            d.site_id = site.id if site else d.site_id
            new_poller = None
        else:
            err = _apply_device_form(s, d, form, st(request).hub)
            if err:
                s.rollback()
                ctx = _device_form_ctx(s, s.get(Device, device_id))
                ctx.update(error=err, form=form)
                return render(request, "device_form.html", ctx, 400)
            new_poller = d.poller_id
        new_group = d.group_id
        events.log(s, "config", f"Settings changed by {_who(request)}", "info", d, username=_who(request))
    push_poller(request, old_poller)
    if new_poller != old_poller:
        push_poller(request, new_poller)
    for gid in {old_group, new_group} - {None}:
        await asyncio.to_thread(st(request).hub.regroup, gid)
    flash(request, "Saved.")
    return back(f"/devices/{device_id}")


@router.post("/devices/{device_id}/delete")
def device_delete(request: Request, device_id: int):
    with st(request).db.session() as s:
        d = s.get(Device, device_id)
        if d is None:
            raise HTTPException(404)
        poller_id, name = d.poller_id, d.hostname
        s.delete(d)
        events.log(s, "config", f"Device {name} deleted by {_who(request)}", "info", username=_who(request))
    push_poller(request, poller_id)
    flash(request, f"Deleted {name} and its history.")
    return back("/devices")


@router.post("/devices/{device_id}/poll")
def device_poll(request: Request, device_id: int):
    with st(request).db.session() as s:
        d = s.get(Device, device_id)
        if d is None:
            raise HTTPException(404)
        sent = st(request).hub.send_soon(d.poller_id, {"type": "poll_now", "device_id": d.id})
    flash(request, "Asked the poller to poll it now. Refresh in a few seconds." if sent
          else "Its poller is not connected right now.", "ok" if sent else "warn")
    return back(f"/devices/{device_id}")


@router.post("/ports/{port_id}/alert")
def port_alert_toggle(request: Request, port_id: int):
    with st(request).db.session() as s:
        p = s.get(Port, port_id)
        if p is None:
            raise HTTPException(404)
        p.alert_on_down = not p.alert_on_down
        dev_id = p.device_id
        events.log(s, "config", f"Port {p.name}: alert when down turned {'on' if p.alert_on_down else 'off'} by {_who(request)}",
                   "info", dev_id, p, username=_who(request))
    nxt = str(request.query_params.get("next") or "")
    return back(nxt if nxt.startswith("/") else f"/devices/{dev_id}?tab=ports")


# ------------------------------------------------------------------ alerts
@router.get("/alerts", response_class=HTMLResponse)
def alerts(request: Request, state: str = "open"):
    with st(request).db.session() as s:
        q = select(Alert).options(selectinload(Alert.device)).order_by(Alert.opened_at.desc())
        if state == "resolved":
            q = q.where(Alert.state == "resolved", Alert.resolved_at >= utcnow() - timedelta(days=7)).limit(300)
        else:
            q = q.where(Alert.state == state if state == "ack" else Alert.state == "open")
        rows = s.scalars(q).all()
        counts = {k: s.scalar(select(func.count(Alert.id)).where(Alert.state == k)) or 0 for k in ("open", "ack")}
        counts["resolved"] = s.scalar(select(func.count(Alert.id)).where(
            Alert.state == "resolved", Alert.resolved_at >= utcnow() - timedelta(days=7))) or 0
        rules = s.scalars(select(AlertRule).order_by(AlertRule.id)).all()
        daily = s.execute(select(func.date(Alert.opened_at), Alert.severity, func.count(Alert.id))
                          .where(Alert.opened_at >= utcnow() - timedelta(days=14))
                          .group_by(func.date(Alert.opened_at), Alert.severity)).all()
    days = []
    today = utcnow().date()
    for i in range(13, -1, -1):
        day = today - timedelta(days=i)
        days.append({"label": day.strftime("%d %b"),
                     "crit": sum(n for d0, sev, n in daily if str(d0) == str(day) and sev == "crit"),
                     "warn": sum(n for d0, sev, n in daily if str(d0) == str(day) and sev != "crit")})
    from . import custom_rules
    with st(request).db.session() as s:
        rule_open = dict(s.execute(select(Alert.rule_key, func.count(Alert.id)).where(Alert.state.in_(("open", "ack")))
                                   .group_by(Alert.rule_key)).all())
    custom = [r for r in rules if r.entity]
    return render(request, "alerts.html", {"alerts": rows, "state": state, "counts": counts, "days": days,
                                           "rules": [r for r in rules if not r.entity], "custom": custom,
                                           "rule_open": rule_open, "describe": custom_rules.describe})


@router.post("/alerts/{alert_id}/ack")
def alert_ack(request: Request, alert_id: int):
    with st(request).db.session() as s:
        a = s.get(Alert, alert_id)
        if a and a.state == "open":
            a.state, a.acked_at = "ack", utcnow()
    return back("/alerts")


@router.post("/alerts/ack-all")
async def alert_ack_all(request: Request):
    """Acknowledge every open alert the person was looking at. The page sends the ids it listed, so an alert
    that opened after the page loaded is left open for someone to see."""
    form = await request.form()
    ids = {int(v) for v in form.getlist("id") if str(v).isdigit()}
    n = 0
    if ids:
        with st(request).db.session() as s:
            now = utcnow()
            for a in s.scalars(select(Alert).where(Alert.id.in_(ids), Alert.state == "open")):
                a.state, a.acked_at = "ack", now
                n += 1
            if n:
                events.log(s, "alert", f"{n} open alert{'s' if n != 1 else ''} acknowledged at once by {_who(request)}",
                           "info", username=_who(request))
    flash(request, f"Acknowledged {n} alert{'s' if n != 1 else ''}." if n else "No open alerts to acknowledge.")
    return back("/alerts")


@router.post("/alerts/rules/{rule_id}")
async def rule_update(request: Request, rule_id: int):
    form = await request.form()
    with st(request).db.session() as s:
        r = s.get(AlertRule, rule_id)
        if r is None:
            raise HTTPException(404)
        r.enabled = form.get("enabled") == "on"
        if form.get("severity") in ("crit", "warn", "info"):
            r.severity = form["severity"]
        try:
            if r.threshold is not None and form.get("threshold"):
                r.threshold = float(form["threshold"])
            if form.get("polls"):
                r.polls = max(1, min(20, int(form["polls"])))
        except ValueError:
            flash(request, "Threshold and polls must be numbers.", "warn")
            return back("/alerts#rules")
    flash(request, f"Rule '{r.name}' saved.")
    return back("/alerts#rules")


# ------------------------------------------------------------------ pollers
@router.get("/pollers", response_class=HTMLResponse)
def pollers(request: Request):
    with st(request).db.session() as s:
        poller_cmds.expire_stale(s)
        rows = s.scalars(select(Poller).order_by(Poller.name)).all()
        counts = dict(s.execute(select(Device.poller_id, func.count(Device.id)).group_by(Device.poller_id)).all())
        integ_counts = dict(s.execute(select(Integration.poller_id, func.count(Integration.id)).group_by(Integration.poller_id)).all())
        interval = st(request).hub.interval(s)
        commands = poller_cmds.latest(s)
        base = (get_setting(s, "poller_base_name", "") or "").strip()
        next_name = poller_cmds.next_poller_name(s, base) if base else None
        group_rows = _group_rows(request, s)
    new_token = request.session.pop("new_token", None)
    return render(request, "pollers.html", {"pollers": rows, "counts": counts, "integ_counts": integ_counts,
                                            "groups": group_rows, "group_names": {g["id"]: g["name"] for g in group_rows},
                                            "failover_default": groups.DEFAULT_FAILOVER,
                                            "connected": set(st(request).hub.conns), "interval": interval,
                                            "new_token": new_token, "commands": commands, "cmd_kinds": poller_cmds.KINDS,
                                            "base_name": base, "next_name": next_name,
                                            "poller_kinds": sorted(k for k, c in REGISTRY.items() if c.runs_on == "poller")})


@router.get("/ui/pollers/status")
def pollers_status(request: Request):
    """Connection state and the latest command of every poller, for the Pollers page to follow commands live."""
    conns = set(st(request).hub.conns)
    with st(request).db.session() as s:
        poller_cmds.expire_stale(s)
        cmds = poller_cmds.latest(s)
        return {str(p.id): {"name": p.name, "connected": p.id in conns, "version": poller_cmds.describe(p),
                            "command": poller_cmds.command_json(cmds.get(p.id))}
                for p in s.scalars(select(Poller).where(Poller.revoked.is_(False)))}


@router.post("/pollers/commands")
async def pollers_command(request: Request):
    form = await request.form()
    kind = str(form.get("kind") or "")
    if kind not in poller_cmds.KINDS:
        raise HTTPException(400, "Unknown command")
    ids = sorted({int(v) for v in form.getlist("poller_ids") if str(v).isdigit()})
    if not ids:
        flash(request, "Tick at least one poller first.", "warn")
        return back("/pollers")
    names = poller_cmds.start(st(request), ids, kind, _who(request))
    label = poller_cmds.KINDS[kind]
    if not names:
        flash(request, "None of those pollers can take commands (revoked or deleted).", "warn")
    else:
        what = names[0] if len(names) == 1 else f"{len(names)} pollers"
        flash(request, f"{label} sent to {what}. The result shows on each poller below"
                       + (" once the poller host has pulled the image and the poller reconnects (usually under 2 minutes)."
                          if kind == "update" else "."))
    return back("/pollers")


@router.post("/pollers/{poller_id}/rename")
def poller_rename(request: Request, poller_id: int, name: str = Form(...)):
    name = name.strip()[:120]
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is None:
            raise HTTPException(404)
        if not name:
            flash(request, "Give the poller a name.", "warn")
            return back("/pollers")
        if name != p.name and s.scalar(select(Poller.id).where(Poller.name == name)):
            flash(request, f"Another poller is already called {name}.", "warn")
            return back("/pollers")
        old, p.name = p.name, name
        if old != name:
            events.log(s, "poller", f"Poller {old} renamed to {name}", username=_who(request))
    flash(request, f"Renamed {old} to {name}." if old != name else "Name unchanged.")
    return back("/pollers")


# ------------------------------------------------------------------ poller groups
def _group_rows(request: Request, s) -> list[dict[str, Any]]:
    conns, failed = st(request).hub.conns, st(request).hub.group_failed
    dev_counts = dict(s.execute(select(Device.group_id, func.count(Device.id)).where(Device.group_id.is_not(None))
                                .group_by(Device.group_id)).all())
    integ_counts = dict(s.execute(select(Integration.group_id, func.count(Integration.id))
                                  .where(Integration.group_id.is_not(None)).group_by(Integration.group_id)).all())
    out = []
    for g in s.scalars(select(PollerGroup).order_by(PollerGroup.name)):
        ms = groups.members(s, g.id)
        out.append({"id": g.id, "name": g.name, "failover_s": groups.failover_seconds(g.failover_s),
                    "members": [{"id": p.id, "name": p.name, "live": p.id in conns,
                                 "failed": p.id in failed.get(g.id, set())} for p in ms],
                    "devices": dev_counts.get(g.id, 0), "integrations": integ_counts.get(g.id, 0)})
    return out


def _apply_group_form(s, g: PollerGroup, form, who: str) -> tuple[str | None, set[int]]:
    """Name, failover time and members from the group form. Returns (error, ids of other groups that lost members)."""
    name = str(form.get("name") or "").strip()[:120]
    if not name:
        return "Give the group a name, for example the site it covers.", set()
    clash = s.scalar(select(PollerGroup.id).where(PollerGroup.name == name))
    if clash and clash != g.id:
        return f"There is already a poller group called {name}.", set()
    g.name, g.failover_s = name, groups.failover_seconds(form.get("failover_s"))
    if g.id is None:
        s.add(g)
        s.flush()
    picked = {int(v) for v in form.getlist("member_ids") if str(v).isdigit()}
    touched: set[int] = set()
    for p in s.scalars(select(Poller).where(Poller.revoked.is_(False))):
        if p.id in picked and p.group_id != g.id:
            if p.group_id:
                touched.add(p.group_id)
            p.group_id = g.id
            events.log(s, "poller", f"Poller {p.name} added to poller group {g.name}", username=who)
        elif p.id not in picked and p.group_id == g.id:
            p.group_id = None
            events.log(s, "poller", f"Poller {p.name} removed from poller group {g.name}", username=who)
    if form.get("adopt") == "on" and picked:
        nd = ni = 0
        for d in s.scalars(select(Device).where(Device.poller_id.in_(picked), Device.group_id.is_(None))):
            d.group_id, nd = g.id, nd + 1
        for i in s.scalars(select(Integration).where(Integration.poller_id.in_(picked), Integration.group_id.is_(None))):
            i.group_id, ni = g.id, ni + 1
        if nd or ni:
            events.log(s, "poller", f"Poller group {g.name} took over {nd} devices and {ni} local APIs from its members",
                       username=who)
    return None, touched


@router.post("/pollers/groups")
async def poller_group_create(request: Request):
    return await _save_group(request, None)


@router.post("/pollers/groups/{group_id}")
async def poller_group_update(request: Request, group_id: int):
    return await _save_group(request, group_id)


async def _save_group(request: Request, group_id: int | None):
    form = await request.form()
    with st(request).db.session() as s:
        g = PollerGroup() if group_id is None else s.get(PollerGroup, group_id)
        if g is None:
            raise HTTPException(404)
        err, touched = _apply_group_form(s, g, form, _who(request))
        if err:
            s.rollback()
            flash(request, err, "warn")
            return back("/pollers#groups")
        gid, name = g.id, g.name
        if group_id is None:
            events.log(s, "poller", f"Poller group {name} created", username=_who(request))
    for x in touched | {gid}:
        await asyncio.to_thread(st(request).hub.regroup, x)
    flash(request, f"Saved poller group {name}. Devices and local APIs assigned to the group are shared across its "
                   "connected members.")
    return back("/pollers#groups")


@router.post("/pollers/groups/{group_id}/delete")
def poller_group_delete(request: Request, group_id: int):
    with st(request).db.session() as s:
        g = s.get(PollerGroup, group_id)
        if g is None:
            raise HTTPException(404)
        name = g.name
        # older databases got the group_id columns without a foreign key, so clear them here rather than rely on it
        for model in (Device, Integration, Poller):
            for row in s.scalars(select(model).where(model.group_id == group_id)):
                row.group_id = None
        groups.resolve_alert(s, group_id)
        s.delete(g)
        events.log(s, "poller", f"Poller group {name} deleted; its devices stay on the poller each was on", username=_who(request))
    st(request).hub.group_failed.pop(group_id, None)
    flash(request, f"Deleted poller group {name}. Each of its devices stays on the poller that was polling it.")
    return back("/pollers#groups")


@router.post("/pollers/{poller_id}/factory-reset")
async def poller_factory_reset(request: Request, poller_id: int):
    from .api import client_ip
    from .users import audit
    form = await request.form()
    me = getattr(request.state, "user", None)
    if me is None or me.role != "admin":
        raise HTTPException(403)
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is None:
            raise HTTPException(404)
        name = p.name
    if str(form.get("confirm_name") or "").strip() != name:
        flash(request, f"Type the poller's name ({name}) exactly to confirm the factory reset.", "warn")
        return back("/pollers")
    force = form.get("force") == "on"
    err = await poller_cmds.factory_reset(st(request), poller_id)
    if err and not force:
        with st(request).db.session() as s:
            audit(s, me.username, client_ip(request), "factory reset failed", f"{name}: {err}"[:500])
        flash(request, f"Factory reset of {name} failed: {err} Nothing was changed. If the poller is gone for good, tick "
                       "'Remove it from the server even if the poller doesn't answer' and try again.", "bad")
        return back("/pollers")
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is not None:
            p.revoked = True
            s.flush()
            s.delete(p)
        how = "the poller wiped its key and config" if not err else f"the poller didn't answer ({err}); removed anyway"
        audit(s, me.username, client_ip(request), "factory reset poller", f"{name}: {how}"[:500])
        events.log(s, "poller", f"Poller {name} factory reset: {how}", "warn", username=me.username)
    ws = st(request).hub.conns.get(poller_id)
    if ws is not None:
        try:
            await ws.close(code=4003)
        except Exception:  # noqa: BLE001
            pass
    if not err:
        flash(request, f"{name} was factory reset: it deleted its key and config and is waiting to be enrolled again, "
                       "and it was removed from this server. Its devices and integrations are unassigned. To use the "
                       "machine again, press Add poller and run the install command with the new token on it.")
    else:
        flash(request, f"{name} was removed from this server, but it didn't confirm the reset ({err}). Its key no "
                       "longer works. On the host, run install-poller.sh --uninstall and remove the linkwatch-poller "
                       "volume, or reinstall it with a new token.", "warn")
    return back("/pollers")


@router.post("/pollers/token")
def poller_token(request: Request):
    token = new_secret("enr", 24)
    with st(request).db.session() as s:
        s.add(EnrollToken(token_hash=sha256(token), hint=token[-4:], expires_at=utcnow() + timedelta(hours=24)))
    request.session["new_token"] = token
    return back("/pollers#install")


@router.post("/pollers/{poller_id}/revoke")
async def poller_revoke(request: Request, poller_id: int):
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is None:
            raise HTTPException(404)
        p.revoked = True
        name = p.name
    ws = st(request).hub.conns.get(poller_id)
    if ws is not None:
        await ws.close(code=4003)
    flash(request, f"Revoked {name}. It can no longer connect; its devices stay until you move or delete them.")
    return back("/pollers")


@router.post("/pollers/{poller_id}/delete")
def poller_delete(request: Request, poller_id: int):
    with st(request).db.session() as s:
        p = s.get(Poller, poller_id)
        if p is None or not p.revoked:
            flash(request, "Revoke the poller before deleting it.", "warn")
            return back("/pollers")
        s.delete(p)
    flash(request, "Poller deleted.")
    return back("/pollers")


# ------------------------------------------------------------------ integrations
@router.get("/integrations", response_class=HTMLResponse)
def integrations(request: Request):
    with st(request).db.session() as s:
        rows = s.scalars(select(Integration).options(selectinload(Integration.poller)).order_by(Integration.name)).all()
    return render(request, "integrations.html", {"integrations": rows, "registry": REGISTRY})


def _integration_ctx(s, kind: str, integ: Integration | None = None, values: dict | None = None) -> dict[str, Any]:
    cls = REGISTRY.get(kind)
    if cls is None:
        raise HTTPException(404, "Unknown integration type")
    return {"cls": cls, "kind": kind, "integ": integ, "values": values or {},
            "pollers": s.scalars(select(Poller).where(Poller.revoked.is_(False)).order_by(Poller.name)).all(),
            "poller_groups": poller_groups(s), "poller_choice": groups.choice(integ)}


@router.get("/integrations/new", response_class=HTMLResponse)
def integration_new(request: Request, kind: str):
    with st(request).db.session() as s:
        ctx = _integration_ctx(s, kind)
    ctx["values"] = {f.name: f.default for f in ctx["cls"].fields}
    return render(request, "integration_form.html", ctx)


def _read_integration_form(cls, form, existing: dict | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for f in cls.fields:
        if f.kind == "bool":
            out[f.name] = form.get(f.name) == "on"
        elif f.kind == "select":
            v = (form.get(f.name) or "").strip()
            out[f.name] = v if v in {c[0] for c in f.choices} else f.default
        elif f.kind == "password":
            v = (form.get(f.name) or "").strip()
            out[f.name] = v or (existing or {}).get(f.name, "")
        else:
            out[f.name] = (form.get(f.name) or "").strip()
    return out


@router.post("/integrations/new")
async def integration_create(request: Request):
    form = await request.form()
    kind = form.get("kind", "")
    with st(request).db.session() as s:
        ctx = _integration_ctx(s, kind)
        cls = ctx["cls"]
        cfg = _read_integration_form(cls, form, None)
        err = _validate_integration(cls, cfg, form, st(request).config.admin_password, getattr(request.state, "user", None))
        if err:
            ctx.update(values=cfg, error=err, name=form.get("name"))
            return render(request, "integration_form.html", ctx, 400)
        integ = Integration(kind=kind, name=(form.get("name") or cls.label).strip()[:120], config_enc=st(request).vault.seal(cfg))
        if cls.runs_on == "poller":
            err = groups.assign(s, st(request).hub, integ, form.get("poller_id"))
            if err:
                ctx.update(values=cfg, error=err, name=form.get("name"))
                return render(request, "integration_form.html", ctx, 400)
        s.add(integ)
        s.flush()
        iid, pid, gid = integ.id, integ.poller_id, integ.group_id
    push_poller(request, pid)
    if gid:
        await asyncio.to_thread(st(request).hub.regroup, gid)
    flash(request, "Integration saved. Use Test to check the credentials." + (" It syncs within a minute." if cls.runs_on == "server" else ""))
    return back(f"/integrations/{iid}")


def _validate_integration(cls, cfg: dict, form, admin_password: str | None = None, user=None) -> str | None:
    from .security import verify_password
    for f in cls.fields:
        typed = (form.get(f.name) or "").strip()
        if f.kind == "password" and typed and not typed.startswith("••") and (
                typed == admin_password or (user is not None and verify_password(typed, user.password_hash))):
            return (f"{f.label} is your VisCon1 sign-in password, most likely filled in by the browser. "
                    "Clear the field (blank keeps the saved value) or paste the real one.")
    missing = [f.label for f in cls.fields if f.required and f.kind != "bool" and not str(cfg.get(f.name, "")).strip()]
    if missing:
        return "Fill in: " + ", ".join(missing)
    if cls.runs_on == "poller" and not form.get("poller_id"):
        return "Choose the poller that can reach this system. On-prem APIs are called from inside your network."
    return None


@router.get("/integrations/{iid}", response_class=HTMLResponse)
def integration_edit(request: Request, iid: int):
    with st(request).db.session() as s:
        integ = s.get(Integration, iid, options=[selectinload(Integration.poller), selectinload(Integration.group)])
        if integ is None:
            raise HTTPException(404)
        cfg = st(request).vault.open(integ.config_enc)
        ctx = _integration_ctx(s, integ.kind, integ)
        ctx["values"] = {f.name: (mask(cfg.get(f.name)) if f.kind == "password" else cfg.get(f.name, f.default)) for f in ctx["cls"].fields}
        ctx["objects"] = s.scalars(select(Device).where(Device.integration_id == iid).order_by(Device.hostname).limit(500)).all()
        from .models import IntegrationObject
        ctx["non_devices"] = s.scalar(select(func.count(IntegrationObject.id)).where(IntegrationObject.integration_id == iid)) or 0
    ctx["test_result"] = request.session.pop("test_result", None)
    return render(request, "integration_form.html", ctx)


@router.post("/integrations/{iid}")
async def integration_update(request: Request, iid: int):
    form = await request.form()
    with st(request).db.session() as s:
        integ = s.get(Integration, iid)
        if integ is None:
            raise HTTPException(404)
        cls = REGISTRY[integ.kind]
        old = st(request).vault.open(integ.config_enc)
        cfg = _read_integration_form(cls, form, old)
        for f in cls.fields:   # a masked value posted back means "unchanged"
            if f.kind == "password" and str(form.get(f.name, "")).startswith("••"):
                cfg[f.name] = old.get(f.name, "")
        err = _validate_integration(cls, cfg, form, st(request).config.admin_password, getattr(request.state, "user", None))
        if err:
            flash(request, err, "warn")
            return back(f"/integrations/{iid}")
        old_poller, old_group = integ.poller_id, integ.group_id
        if cls.runs_on == "poller":
            err = groups.assign(s, st(request).hub, integ, form.get("poller_id"))
            if err:
                s.rollback()
                flash(request, err, "warn")
                return back(f"/integrations/{iid}")
        else:
            integ.poller_id, integ.group_id = None, None
        integ.name = (form.get("name") or integ.name).strip()[:120]
        integ.config_enc = st(request).vault.seal(cfg)
        integ.enabled = form.get("enabled") == "on"
        new_poller, new_group = integ.poller_id, integ.group_id
    push_poller(request, old_poller)
    if new_poller != old_poller:
        push_poller(request, new_poller)
    for gid in {old_group, new_group} - {None}:
        await asyncio.to_thread(st(request).hub.regroup, gid)
    flash(request, "Saved.")
    return back(f"/integrations/{iid}")


@router.post("/integrations/{iid}/test")
def integration_test(request: Request, iid: int):
    with st(request).db.session() as s:
        integ = s.get(Integration, iid)
        if integ is None:
            raise HTTPException(404)
        kind, cfg = integ.kind, st(request).vault.open(integ.config_enc)
    if REGISTRY[kind].runs_on == "poller":
        request.session["test_result"] = ["warn", "This system is reached through a poller, so it is tested on the poller's next "
                                          "cycle. Check the status above after the next sync, or press Sync now."]
        return back(f"/integrations/{iid}")
    try:
        client = build(kind, cfg)
        try:
            msg = client.test()
            errs = getattr(client, "errors", [])
        finally:
            client.close()
        request.session["test_result"] = ["ok" if not errs else "warn", msg + ("" if not errs else " Problems: " + "; ".join(errs))]
    except IntegrationError as exc:
        request.session["test_result"] = ["bad", str(exc)]
    return back(f"/integrations/{iid}")


@router.post("/integrations/{iid}/sync")
async def integration_sync(request: Request, iid: int):
    import asyncio
    from .jobs import run_server_integration
    with st(request).db.session() as s:
        integ = s.get(Integration, iid)
        if integ is None:
            raise HTTPException(404)
        kind, pid = integ.kind, integ.poller_id
    if REGISTRY[kind].runs_on == "server":
        from . import syncprogress
        if syncprogress.start(iid):
            # runs in the background; the page we send the browser back to shows its progress and reloads when done
            asyncio.get_running_loop().run_in_executor(None, run_server_integration, st(request), iid, True)
        else:
            flash(request, "A sync is already running. Its progress is shown below.", "warn")
    else:
        await st(request).hub.push_config(pid) if pid else None
        flash(request, "Sent the latest settings to the poller; it runs on the next cycle.")
    return back(f"/integrations/{iid}")


@router.post("/integrations/{iid}/delete")
def integration_delete(request: Request, iid: int):
    with st(request).db.session() as s:
        integ = s.get(Integration, iid)
        if integ is None:
            raise HTTPException(404)
        pid = integ.poller_id
        from .models import Alert, IntegrationObject
        refs = [f"object:{oid}" for oid in s.scalars(select(IntegrationObject.id).where(IntegrationObject.integration_id == iid))]
        for a in s.scalars(select(Alert).where(Alert.ref.in_(refs), Alert.state.in_(("open", "ack")))) if refs else []:
            a.state, a.resolved_at = "resolved", utcnow()     # its objects go with it (ON DELETE CASCADE)
        for d in s.scalars(select(Device).where(Device.integration_id == iid)):
            if d.source == integ.kind:
                s.delete(d)
            else:
                d.integration_id, d.external_id = None, None
                d.extra = {k: v for k, v in (d.extra or {}).items() if k != "api"}
        s.delete(integ)
    push_poller(request, pid)
    flash(request, "Integration and the objects it created were deleted.")
    return back("/integrations")


# ------------------------------------------------------------------ settings
@router.get("/settings", response_class=HTMLResponse)
def settings(request: Request):
    with st(request).db.session() as s:
        profiles = s.scalars(select(SnmpProfile).order_by(SnmpProfile.name)).all()
        usage = dict(s.execute(select(Device.snmp_profile_id, func.count(Device.id)).group_by(Device.snmp_profile_id)).all())
        transports = s.scalars(select(Transport).order_by(Transport.name)).all()
        keys = s.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
        interval = st(request).hub.interval(s)
        base_name = (get_setting(s, "poller_base_name", "") or "").strip()
        next_name = poller_cmds.next_poller_name(s, base_name) if base_name else None
        isp_ranges, isp_lookup = isp.ranges_text(isp.ranges(s)), isp.lookup_enabled(s)
        geo = geoip.file_status(s, st(request).config)
        geo_rules = georules.text(georules.load(s))
        from .assistant import Settings as AssistantSettings
        ai = AssistantSettings.load(s, st(request).vault)
        from .assistant_views import offered_models
        ai_models = offered_models(s)
    return render(request, "settings.html", {
        "ai": ai, "ai_key": mask(ai.api_key), "ai_models": ai_models,
        "isp_ranges": isp_ranges, "isp_lookup": isp_lookup, "geo": geo, "geo_rules": geo_rules,
        "profiles": profiles, "usage": usage, "transports": transports, "keys": keys, "interval": interval,
        "base_name": base_name, "next_name": next_name,
        "transport_kinds": TRANSPORT_KINDS, "auth_protocols": SNMP_AUTH, "priv_protocols": SNMP_PRIV,
        "new_key": request.session.pop("new_key", None)})


@router.post("/settings/interval")
def settings_interval(request: Request, interval: int = Form(...)):
    interval = max(60, min(3600, interval))
    with st(request).db.session() as s:
        set_setting(s, "poll_interval", str(interval))
        pollers = s.scalars(select(Poller.id)).all()
    for pid in pollers:
        push_poller(request, pid)
    flash(request, f"Polling every {interval} seconds.")
    return back("/settings")


@router.post("/settings/isps")
def settings_isps(request: Request, ranges: str = Form(""), lookup: str = Form("")):
    rows, bad = isp.parse_ranges(ranges)
    if bad:
        flash(request, "Could not read: " + "; ".join(bad[:5]) + ". Write one CIDR = ISP name per line.", "warn")
        return back("/settings#isps")
    with st(request).db.session() as s:
        isp.set_ranges(s, rows)
        set_setting(s, isp.LOOKUP_SETTING, "on" if lookup else "off")
    flash(request, f"Saved {len(rows)} ISP range{'s' if len(rows) != 1 else ''}; online lookup {'on' if lookup else 'off'}.")
    return back("/settings#isps")


@router.post("/settings/geoip")
def settings_geoip(request: Request, online: str = Form(""), auto: str = Form("")):
    with st(request).db.session() as s:
        set_setting(s, geoip.ONLINE_SETTING, "on" if online else "off")
        set_setting(s, geoip.AUTO_SETTING, "on" if auto else "off")
        events.log(s, "config", f"Geo-IP settings changed by {_who(request)}", "info", username=_who(request))
    flash(request, f"Online geo lookups {'on' if online else 'off'}; monthly DB-IP refresh {'on' if auto else 'off'}.")
    return back("/settings#geoip")


@router.post("/settings/geoip/rules")
def settings_geoip_rules(request: Request, rules: str = Form("")):
    rows, bad = georules.parse(rules)
    if bad:
        flash(request, "Could not read: " + "; ".join(bad[:5]) + ". Write one IP or CIDR = lat, lon, city, country "
              "(or = anycast, or = geoip) per line.", "warn")
        return back("/settings#geoip")
    with st(request).db.session() as s:
        georules.save(s, rows)
        events.log(s, "config", f"Path map location overrides changed by {_who(request)}", "info", username=_who(request))
    flash(request, f"Saved {len(rows)} location override{'s' if len(rows) != 1 else ''}.")
    return back("/settings#geoip")


@router.post("/settings/geoip/download")
async def settings_geoip_download(request: Request):
    def run():
        with st(request).db.session() as s:
            info = geoip.download_dbip(s, st(request).config)
            events.log(s, "config", f"Geo-IP database {info['name']} downloaded by {_who(request)}", "info", username=_who(request))
            return info
    try:
        info = await asyncio.to_thread(run)
    except (httpx.HTTPError, ValueError, OSError) as exc:
        flash(request, f"Could not download the DB-IP city database: {exc}", "warn")
        return back("/settings#geoip")
    flash(request, f"{info['name']} installed. The path map now places hops with it.")
    return back("/settings#geoip")


@router.post("/settings/geoip/upload")
async def settings_geoip_upload(request: Request, file: UploadFile = File(...)):
    def run():
        with st(request).db.session() as s:
            info = geoip.install_upload(s, st(request).config, file.file, file.filename or "")
            events.log(s, "config", f"Geo-IP database {info['name']} uploaded by {_who(request)}", "info", username=_who(request))
            return info
    try:
        info = await asyncio.to_thread(run)
    except (ValueError, OSError) as exc:
        flash(request, f"Could not use that file: {exc}", "warn")
        return back("/settings#geoip")
    flash(request, f"{info['type']} database installed. The path map now places hops with it.")
    return back("/settings#geoip")


@router.post("/settings/geoip/remove")
def settings_geoip_remove(request: Request):
    with st(request).db.session() as s:
        geoip.remove_file(s, st(request).config)
        events.log(s, "config", f"Geo-IP database removed by {_who(request)}", "info", username=_who(request))
    flash(request, "City database removed.")
    return back("/settings#geoip")


@router.post("/settings/pollers")
def settings_pollers(request: Request, base_name: str = Form("")):
    base = base_name.strip()
    problem = poller_cmds.base_name_problem(base)
    if problem:
        flash(request, problem, "warn")
        return back("/settings#pollers")
    with st(request).db.session() as s:
        set_setting(s, "poller_base_name", base)
        nxt = poller_cmds.next_poller_name(s, base) if base else None
    flash(request, f"New pollers will be named {base}.1, {base}.2, and so on (the next one: {nxt}). Existing pollers "
                   "keep their names." if base else "New pollers will use the name given when they are installed.")
    return back("/settings#pollers")


@router.post("/settings/snmp")
async def snmp_profile_save(request: Request):
    form = await request.form()
    name = (form.get("name") or "").strip()
    if not name:
        flash(request, "Give the credential set a name.", "warn")
        return back("/settings#snmp")
    cfg, err = read_snmp_creds(form)
    if err:
        flash(request, err, "warn")
        return back("/settings#snmp")
    with st(request).db.session() as s:
        if s.scalar(select(SnmpProfile).where(SnmpProfile.name == name)):
            flash(request, "A credential set with that name already exists.", "warn")
            return back("/settings#snmp")
        s.add(SnmpProfile(name=name, version=cfg["version"], config_enc=st(request).vault.seal(cfg)))
    flash(request, f"Saved SNMP credentials '{name}'.")
    return back("/settings#snmp")


@router.post("/settings/snmp/{pid}/delete")
def snmp_profile_delete(request: Request, pid: int):
    with st(request).db.session() as s:
        p = s.get(SnmpProfile, pid)
        if p is None:
            raise HTTPException(404)
        if s.scalar(select(func.count(Device.id)).where(Device.snmp_profile_id == pid)):
            flash(request, "Devices still use these credentials. Move them to another set first.", "warn")
            return back("/settings#snmp")
        s.delete(p)
    flash(request, "Deleted.")
    return back("/settings#snmp")


@router.post("/settings/transports")
async def transport_save(request: Request):
    form = await request.form()
    kind = form.get("kind", "")
    if kind not in TRANSPORT_KINDS:
        raise HTTPException(400)
    if kind == "email":
        cfg = {k: (form.get(k) or "").strip() for k in ("host", "port", "username", "password", "sender", "recipients")}
        cfg["starttls"] = form.get("starttls") == "on"
        ok = cfg["host"] and cfg["sender"] and cfg["recipients"]
    else:
        cfg = {"url": (form.get("url") or "").strip()}
        ok = cfg["url"].startswith("https://")
    if not ok:
        flash(request, "Fill in the server, sender and recipients." if kind == "email" else "The webhook URL must start with https://", "warn")
        return back("/settings#transports")
    with st(request).db.session() as s:
        s.add(Transport(kind=kind, name=(form.get("name") or TRANSPORT_KINDS[kind][0]).strip()[:120],
                        config_enc=st(request).vault.seal(cfg), min_severity=form.get("min_severity") or "warn"))
    flash(request, "Notification target added. Use Send test to check it.")
    return back("/settings#transports")


@router.post("/settings/transports/{tid}/test")
def transport_test(request: Request, tid: int):
    with st(request).db.session() as s:
        t = s.get(Transport, tid)
        if t is None:
            raise HTTPException(404)
        try:
            send_one(t.kind, st(request).vault.open(t.config_enc),
                     AlertEvent("opened", 0, "info", "VisCon1 test notification", "If you can read this, alerts will reach you here.", None),
                     st(request).config.public_url)
            t.last_result = "Test sent"
            flash(request, f"Test sent to {t.name}.")
        except Exception as exc:
            t.last_result = f"Failed: {exc.__class__.__name__}: {exc}"[:255]
            flash(request, f"Could not send: {exc}", "bad")
    return back("/settings#transports")


@router.post("/settings/transports/{tid}/delete")
def transport_delete(request: Request, tid: int):
    with st(request).db.session() as s:
        t = s.get(Transport, tid)
        if t:
            s.delete(t)
    return back("/settings#transports")


@router.post("/settings/apikeys")
def apikey_create(request: Request, name: str = Form(...), scope: str = Form("ro")):
    key = new_secret("lw", 24)
    with st(request).db.session() as s:
        s.add(ApiKey(name=name.strip()[:120] or "API key", prefix=key[:7], key_hash=sha256(key), scope="rw" if scope == "rw" else "ro"))
    request.session["new_key"] = key
    return back("/settings#api")


@router.post("/settings/apikeys/{kid}/delete")
def apikey_delete(request: Request, kid: int):
    with st(request).db.session() as s:
        k = s.get(ApiKey, kid)
        if k:
            s.delete(k)
    flash(request, "API key revoked.")
    return back("/settings#api")
