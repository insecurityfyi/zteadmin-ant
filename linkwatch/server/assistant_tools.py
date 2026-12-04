"""The assistant's tools: read-only lookups over VisCon1's database.

Every tool takes a session and plain arguments and returns JSON-ready data. None of them writes, calls a device or an
outside service, or reads an encrypted column; each builds its answer from an explicit list of fields. Results are
trimmed (lists, long strings, total size) so a small local model's context isn't flooded, and the caller still passes
everything through ``assistant.Redactor`` before it leaves.
"""
from __future__ import annotations

import json
import statistics
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Callable

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from .models import (
    Alert,
    Device,
    DeviceMetric,
    Event,
    GeoInfo,
    Integration,
    Neighbor,
    PathProbe,
    PathResult,
    Poller,
    Port,
    Sensor,
    Site,
    SpeedTest,
    utcnow,
)

MAX_CHARS = 14000       # per tool result, after trimming
MAX_LIST = 40


@dataclass
class Context:
    state: Any

    @property
    def connected(self) -> set[int]:
        hub = getattr(self.state, "hub", None)
        return set(getattr(hub, "conns", {}) or {})


@dataclass
class Tool:
    name: str
    description: str
    params: dict[str, dict]
    required: tuple[str, ...]
    fn: Callable[..., Any]


TOOLS: dict[str, Tool] = {}


def tool(name: str, description: str, params: dict[str, dict] | None = None, required: tuple[str, ...] = ()):
    def wrap(fn):
        TOOLS[name] = Tool(name, description, params or {}, required, fn)
        return fn
    return wrap


def schemas() -> list[dict[str, Any]]:
    """OpenAI-style function definitions for every tool."""
    return [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": {
        "type": "object", "properties": t.params, "required": list(t.required)}}} for t in TOOLS.values()]


def run(state, name: str, args: dict[str, Any]) -> Any:
    """Run one tool in its own read-only session. Unknown tools and bad arguments come back as {"error": ...}."""
    t = TOOLS.get(name)
    if t is None:
        return {"error": f"There is no tool called {name!r}. Tools: {', '.join(TOOLS)}"}
    allowed = {k: v for k, v in (args or {}).items() if k in t.params}
    try:
        with state.db.session() as s:
            out = t.fn(s, Context(state), **allowed)
            s.rollback()          # read-only: nothing a tool touched is ever committed
        return trim(out)
    except (TypeError, ValueError) as exc:
        return {"error": f"Bad arguments for {name}: {exc}"}


# ------------------------------------------------------------------ helpers
def trim(v: Any, depth: int = 0) -> Any:
    def go(x, d):
        if d > 7:
            return "…"
        if isinstance(x, dict):
            return {k: go(y, d + 1) for k, y in x.items()}
        if isinstance(x, (list, tuple)):
            items = [go(y, d + 1) for y in list(x)[:MAX_LIST]]
            if len(x) > MAX_LIST:
                items.append(f"… and {len(x) - MAX_LIST} more (narrow the search to see them)")
            return items
        if isinstance(x, str) and len(x) > 400:
            return x[:400] + "…"
        if isinstance(x, float):
            return round(x, 2)
        return x
    out = go(v, depth)
    text = json.dumps(out, default=str)
    if len(text) > MAX_CHARS:
        return {"truncated": True, "note": "The result was too large and was cut. Ask for something narrower.",
                "partial": text[:MAX_CHARS]}
    return out


def _ts(dt) -> str | None:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else None


def _int(v, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _device_row(d: Device) -> dict[str, Any]:
    return {"id": d.id, "name": d.hostname, "ip": d.ip, "type": d.type, "platform": d.platform,
            "site": d.site.name if d.site else None, "status": d.status, "reason": d.status_reason,
            "status_since": _ts(d.status_since), "cpu_pct": d.cpu, "mem_pct": d.mem, "ping_ms": d.ping_ms,
            "loss_pct": d.loss_pct, "source": d.source, "poller": d.poller.name if d.poller else None,
            "disabled": d.disabled or None, "url": f"/devices/{d.id}"}


def find_device(s: Session, ref: Any) -> tuple[Device | None, list[Device]]:
    """A device by id, exact name or address, else the candidates whose name, address or system name contains it."""
    ref = str(ref or "").strip()
    if not ref:
        return None, []
    q = select(Device).options(selectinload(Device.site), selectinload(Device.poller))
    if ref.isdigit():
        d = s.scalar(q.where(Device.id == int(ref)))
        if d:
            return d, []
    exact = s.scalars(q.where(or_(func.lower(Device.hostname) == ref.lower(), Device.ip == ref,
                                  func.lower(Device.sys_name) == ref.lower()))).all()
    if len(exact) == 1:
        return exact[0], []
    like = f"%{ref}%"
    cands = exact or s.scalars(q.where(or_(Device.hostname.ilike(like), Device.ip.ilike(like), Device.sys_name.ilike(like)))
                               .order_by(Device.hostname).limit(15)).all()
    if len(cands) == 1:
        return cands[0], []
    return None, list(cands)


def _not_found(kind: str, ref: Any, cands: list, row) -> dict[str, Any]:
    if cands:
        return {"error": f"More than one {kind} matches {ref!r}. Call again with one of these ids.",
                "candidates": [row(c) for c in cands]}
    return {"error": f"No {kind} matches {ref!r}."}


# ------------------------------------------------------------------ tools
@tool("network_overview", "Counts of devices by status, open alerts by severity, pollers, integrations and path probes. "
      "Start here for general questions such as 'is anything wrong?'.")
def network_overview(s: Session, ctx: Context) -> dict[str, Any]:
    return snapshot(s, ctx, detail=True)


@tool("search_devices", "Find devices by name, IP address, platform, serial, site or system name, optionally filtered "
      "by status (up, down, warn, unknown, off) or type (e.g. Firewall, Switch, Router).",
      {"query": {"type": "string", "description": "Text to look for; empty lists everything"},
       "status": {"type": "string"}, "type": {"type": "string"}, "site": {"type": "string"},
       "limit": {"type": "integer", "description": "At most 50"}})
def search_devices(s: Session, ctx: Context, query: str = "", status: str = "", type: str = "", site: str = "",
                   limit: int = 25) -> dict[str, Any]:
    q = select(Device).options(selectinload(Device.site), selectinload(Device.poller)).outerjoin(Site, Device.site_id == Site.id)
    if query:
        like = f"%{str(query).strip()}%"
        q = q.where(or_(Device.hostname.ilike(like), Device.ip.ilike(like), Device.platform.ilike(like),
                        Device.serial.ilike(like), Device.sys_name.ilike(like), Site.name.ilike(like),
                        Device.sys_location.ilike(like)))
    if status:
        q = q.where(Device.status == str(status).lower())
    if type:
        q = q.where(Device.type.ilike(str(type)))
    if site:
        q = q.where(Site.name.ilike(f"%{site}%"))
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = s.scalars(q.order_by(Device.status != "down", Device.hostname).limit(_int(limit, 25, 1, 50))).all()
    return {"total": total, "devices": [_device_row(d) for d in rows]}


@tool("device_detail", "Everything about one device: status, system info, ports that are down, busy or erroring, "
      "health sensors with problems, neighbours, open alerts and recent events.",
      {"device": {"type": "string", "description": "Device id, name or IP address"}}, ("device",))
def device_detail(s: Session, ctx: Context, device: str = "") -> dict[str, Any]:
    d, cands = find_device(s, device)
    if d is None:
        return _not_found("device", device, cands, _device_row)
    out = _device_row(d)
    out.update({"sys_name": d.sys_name, "sys_descr": d.sys_descr, "location": d.sys_location, "serial": d.serial,
                "uptime_h": round(d.uptime_s / 3600, 1) if d.uptime_s else None, "last_polled": _ts(d.last_polled),
                "integration": d.integration.name if d.integration else None, "detail": d.detail})
    ports = list(d.ports)
    out["ports"] = {
        "total": len(ports), "up": sum(1 for p in ports if p.oper == "up"),
        "down_but_enabled": [{"name": p.name, "alias": p.alias, "watched": p.alert_on_down, "url": f"/ports/{p.id}"}
                             for p in ports if p.admin == "up" and p.oper not in ("up", None)][:20],
        "busiest": [{"name": p.name, "alias": p.alias, "util_pct": p.util_pct, "in_bps": p.in_bps, "out_bps": p.out_bps,
                     "speed_mbps": p.speed_mbps, "url": f"/ports/{p.id}"}
                    for p in sorted(ports, key=lambda p: -(p.util_pct or 0))[:8] if p.util_pct],
        "errors": [{"name": p.name, "in_err_per_poll": p.in_err_rate, "out_err_per_poll": p.out_err_rate,
                    "in_discards": p.in_disc_rate, "out_discards": p.out_disc_rate, "url": f"/ports/{p.id}"}
                   for p in ports if (p.in_err_rate or 0) + (p.out_err_rate or 0) + (p.in_disc_rate or 0) + (p.out_disc_rate or 0) > 0][:15],
    }
    sensors = s.scalars(select(Sensor).where(Sensor.device_id == d.id)).all()
    out["sensor_problems"] = [{"name": x.name, "kind": x.kind, "value": x.value, "unit": x.unit, "status": x.status}
                              for x in sensors if x.status != "ok"][:20]
    temps = [x.value for x in sensors if x.kind == "temperature" and x.value is not None]
    if temps:
        out["max_temperature_c"] = max(temps)
    out["neighbours"] = [{"local_port": n.local_port, "remote": n.remote_name, "remote_port": n.remote_port,
                          "protocol": n.protocol} for n in s.scalars(select(Neighbor).where(Neighbor.device_id == d.id).limit(20))]
    out["open_alerts"] = [_alert_row(a) for a in s.scalars(select(Alert).where(Alert.device_id == d.id, Alert.state != "resolved")
                                                           .order_by(Alert.opened_at.desc()).limit(15))]
    out["recent_events"] = [_event_row(e) for e in s.scalars(select(Event).where(Event.device_id == d.id)
                                                             .order_by(Event.at.desc()).limit(15))]
    return out


@tool("device_history", "CPU, memory, ping latency and packet loss of one device over the last hours: min, average, max "
      "and hourly averages, to tell a new problem from a normal pattern.",
      {"device": {"type": "string"}, "hours": {"type": "integer", "description": "1 to 720, default 24"}}, ("device",))
def device_history(s: Session, ctx: Context, device: str = "", hours: int = 24) -> dict[str, Any]:
    d, cands = find_device(s, device)
    if d is None:
        return _not_found("device", device, cands, _device_row)
    hours = _int(hours, 24, 1, 720)
    rows = s.scalars(select(DeviceMetric).where(DeviceMetric.device_id == d.id, DeviceMetric.ts >= utcnow() - timedelta(hours=hours))
                     .order_by(DeviceMetric.ts)).all()
    out: dict[str, Any] = {"device": d.hostname, "hours": hours, "samples": len(rows), "url": f"/devices/{d.id}"}
    for attr in ("cpu", "mem", "ping_ms", "loss_pct"):
        vals = [getattr(r, attr) for r in rows if getattr(r, attr) is not None]
        if vals:
            out[attr] = {"min": min(vals), "avg": sum(vals) / len(vals), "max": max(vals), "latest": vals[-1]}
    buckets: dict[str, list] = {}
    for r in rows:
        buckets.setdefault(r.ts.strftime("%m-%d %H:00"), []).append(r)
    out["hourly"] = [{"hour": h, **{a: round(sum(v) / len(v), 2) for a in ("cpu", "ping_ms", "loss_pct")
                                    for v in [[getattr(x, a) for x in rs if getattr(x, a) is not None]] if v}}
                     for h, rs in list(buckets.items())[-48:]]
    return out


def _alert_row(a: Alert) -> dict[str, Any]:
    return {"id": a.id, "title": a.title, "severity": a.severity, "state": a.state, "rule": a.rule_key, "detail": a.detail,
            "device": a.device.hostname if a.device else None, "opened": _ts(a.opened_at), "resolved": _ts(a.resolved_at),
            "url": f"/devices/{a.device_id}" if a.device_id else "/alerts"}


def _event_row(e: Event) -> dict[str, Any]:
    return {"at": _ts(e.at), "kind": e.kind, "severity": e.severity, "message": e.message,
            "device": e.device.hostname if e.device else None}


@tool("list_alerts", "Alerts, newest first. state is open (default), ack, resolved or all.",
      {"state": {"type": "string"}, "severity": {"type": "string", "description": "crit, warn or info"},
       "search": {"type": "string", "description": "Text in the title, detail or device name"},
       "limit": {"type": "integer"}})
def list_alerts(s: Session, ctx: Context, state: str = "open", severity: str = "", search: str = "", limit: int = 30) -> dict[str, Any]:
    q = select(Alert).options(selectinload(Alert.device)).outerjoin(Device, Alert.device_id == Device.id)
    if state and state != "all":
        q = q.where(Alert.state == state)
    if severity:
        q = q.where(Alert.severity == severity)
    if search:
        like = f"%{search}%"
        q = q.where(or_(Alert.title.ilike(like), Alert.detail.ilike(like), Device.hostname.ilike(like)))
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = s.scalars(q.order_by(Alert.opened_at.desc()).limit(_int(limit, 30, 1, 60))).all()
    return {"total": total, "alerts": [_alert_row(a) for a in rows]}


@tool("recent_events", "The event log: device and port up/down, alerts opening and clearing, poller connections, "
      "integration failures and configuration changes.",
      {"hours": {"type": "integer", "description": "How far back, default 24, at most 720"},
       "device": {"type": "string", "description": "Only this device (id, name or IP)"},
       "kind": {"type": "string", "description": "device, port, alert, config, poller or integration"},
       "search": {"type": "string"}, "limit": {"type": "integer"}})
def recent_events(s: Session, ctx: Context, hours: int = 24, device: str = "", kind: str = "", search: str = "",
                  limit: int = 40) -> dict[str, Any]:
    q = select(Event).options(selectinload(Event.device)).where(Event.at >= utcnow() - timedelta(hours=_int(hours, 24, 1, 720)))
    if device:
        d, cands = find_device(s, device)
        if d is None:
            return _not_found("device", device, cands, _device_row)
        q = q.where(Event.device_id == d.id)
    if kind:
        q = q.where(Event.kind == kind)
    if search:
        q = q.where(Event.message.ilike(f"%{search}%"))
    rows = s.scalars(q.order_by(Event.at.desc()).limit(_int(limit, 40, 1, 80))).all()
    return {"events": [_event_row(e) for e in rows]}


# ---- path probes
def _latest(s: Session, probe_id: int) -> dict[int, PathResult]:
    out: dict[int, PathResult] = {}
    for r in s.scalars(select(PathResult).where(PathResult.probe_id == probe_id, PathResult.ts >= utcnow() - timedelta(days=2))
                       .order_by(PathResult.ts.desc()).limit(200)):
        out.setdefault(r.poller_id, r)
    return out


def _status(r: PathResult | None, p: PathProbe) -> str:
    if r is None:
        return "no recent result"
    if not r.ok:
        return "error"
    if not r.reached:
        return "target not reached"
    if (r.loss_pct or 0) > (p.loss_pct or 0) or (p.latency_ms is not None and (r.avg_ms or 0) > p.latency_ms):
        return "degraded"
    return "ok"


def _pollers(s: Session) -> dict[int, str]:
    return dict(s.execute(select(Poller.id, Poller.name)).all())


def _probe_row(p: PathProbe) -> dict[str, Any]:
    return {"id": p.id, "name": p.name, "target": p.target, "protocol": p.protocol, "url": f"/probes/{p.id}"}


@tool("list_path_probes", "Every path probe (hop-by-hop trace run by pollers) with its latest result from each poller: "
      "status, latency, jitter, loss, hop count and the networks (AS) it crosses. Use it to find the probe a question "
      "is about, e.g. one named after a site or a SaaS app.",
      {"search": {"type": "string", "description": "Text in the probe name or target"}})
def list_path_probes(s: Session, ctx: Context, search: str = "") -> dict[str, Any]:
    from . import paths
    names = _pollers(s)
    q = select(PathProbe).order_by(PathProbe.name)
    if search:
        like = f"%{search}%"
        q = q.where(or_(PathProbe.name.ilike(like), PathProbe.target.ilike(like)))
    out = []
    for p in s.scalars(q):
        latest = _latest(s, p.id)
        cache = paths.lookup(s, [h["ip"] for r in latest.values() for h in (r.hops or []) if h.get("ip")], budget=0)
        per = []
        for pid in p.poller_ids or []:
            r = latest.get(pid)
            nets = []
            for h in (r.hops if r else []) or []:
                n = paths.network_of(h.get("ip"), cache)
                if h.get("ip") and n["key"] not in (None, "?") and (not nets or nets[-1] != n["name"]):
                    nets.append(n["name"])
            per.append({"poller": names.get(pid, f"#{pid}"), "status": _status(r, p), "at": _ts(r.ts) if r else None,
                        "avg_ms": r.avg_ms if r else None, "worst_ms": r.worst_ms if r else None,
                        "jitter_ms": r.jitter_ms if r else None, "loss_pct": r.loss_pct if r else None,
                        "hops": r.hop_count if r else None, "error": r.error if r else None, "networks": nets,
                        "url": f"/probes/{p.id}?poller={pid}"})
        out.append({**_probe_row(p), "enabled": p.enabled, "alert_loss_pct": p.loss_pct, "alert_latency_ms": p.latency_ms,
                    "from_pollers": per})
    return {"probes": out}


def find_probe(s: Session, ref: Any) -> tuple[PathProbe | None, list[PathProbe]]:
    ref = str(ref or "").strip()
    if ref.isdigit():
        p = s.get(PathProbe, int(ref))
        if p:
            return p, []
    exact = s.scalars(select(PathProbe).where(or_(func.lower(PathProbe.name) == ref.lower(), PathProbe.target == ref))).all()
    if len(exact) == 1:
        return exact[0], []
    like = f"%{ref}%"
    cands = exact or s.scalars(select(PathProbe).where(or_(PathProbe.name.ilike(like), PathProbe.target.ilike(like)))
                               .order_by(PathProbe.name).limit(15)).all()
    return (cands[0], []) if len(cands) == 1 else (None, list(cands))


@tool("path_probe_detail", "One path probe in depth: the latest hops (address, network, city, loss, latency, jitter and the "
      "latency each hop adds), tunnels or SSE edges seen on the path, path MTU, and how the last 24 hours and 7 days "
      "compare (baseline latency, loss, route and network changes). Use it to explain why a path is slow or lossy.",
      {"probe": {"type": "string", "description": "Probe id, name or target"},
       "poller": {"type": "string", "description": "Only from this poller (name); default all"}}, ("probe",))
def path_probe_detail(s: Session, ctx: Context, probe: str = "", poller: str = "") -> dict[str, Any]:
    from . import overlays, paths
    p, cands = find_probe(s, probe)
    if p is None:
        return _not_found("path probe", probe, cands, _probe_row)
    names = _pollers(s)
    latest = _latest(s, p.id)
    tunnels = overlays.tunnel_index(s)
    out = {**_probe_row(p), "count_per_hop": p.count, "every_s": p.interval_s,
           "alert_loss_pct": p.loss_pct, "alert_latency_ms": p.latency_ms, "from_pollers": []}
    for pid in p.poller_ids or []:
        pname = names.get(pid, f"#{pid}")
        if poller and str(poller).lower() not in pname.lower():
            continue
        r = latest.get(pid)
        row: dict[str, Any] = {"poller": pname, "status": _status(r, p), "url": f"/probes/{p.id}?poller={pid}"}
        if r is not None:
            hops = r.hops or []
            cache = paths.lookup(s, [h["ip"] for h in hops if h.get("ip")], budget=0)
            geo = {g.ip: g for g in s.scalars(select(GeoInfo).where(GeoInfo.ip.in_([h["ip"] for h in hops if h.get("ip")])))}
            row.update({"at": _ts(r.ts), "reached": r.reached, "error": r.error, "avg_ms": r.avg_ms, "best_ms": r.best_ms,
                        "worst_ms": r.worst_ms, "jitter_ms": r.jitter_ms, "loss_pct": r.loss_pct, "path_mtu": r.pmtu,
                        "change_vs_previous_run": r.changed})
            row["hops"] = []
            for i, h in enumerate(hops):
                n = paths.network_of(h.get("ip"), cache)
                g = geo.get(h.get("ip") or "")
                row["hops"].append({"n": h.get("n"), "ip": h.get("ip"), "network": n["name"], "asn": n["asn"],
                                    "city": ", ".join(x for x in (g.city, g.country) if x) if g else None,
                                    "loss_pct": h.get("loss"), "avg_ms": h.get("avg"), "worst_ms": h.get("worst"),
                                    "jitter_ms": h.get("jitter"), "adds_ms": paths.hop_delta(hops, i),
                                    "health": paths.hop_health(hops, i)})
            found = overlays.detect(hops, cache, r.mtu, tunnels)
            row["overlays"] = [{"what": f.get("label"), "tag": f.get("tag"), "confidence": f.get("confidence"),
                                "hops": [f.get("from_n"), f.get("to_n")], "evidence": f.get("evidence")}
                               for f in found.get("findings", [])]
            if found.get("summary"):
                row["overlay_summary"] = found["summary"]
        hist = s.scalars(select(PathResult).where(PathResult.probe_id == p.id, PathResult.poller_id == pid,
                                                  PathResult.ts >= utcnow() - timedelta(days=7)).order_by(PathResult.ts)).all()
        day = [h for h in hist if h.ts >= utcnow() - timedelta(hours=24)]

        def stats(rows):
            lat = [x.avg_ms for x in rows if x.ok and x.avg_ms is not None]
            loss = [x.loss_pct for x in rows if x.ok and x.loss_pct is not None]
            return {"runs": len(rows), "failed_runs": sum(1 for x in rows if not x.ok or not x.reached),
                    "median_ms": statistics.median(lat) if lat else None, "max_ms": max(lat) if lat else None,
                    "avg_loss_pct": sum(loss) / len(loss) if loss else None,
                    "runs_with_loss": sum(1 for v in loss if v > 0)}
        row["last_24h"], row["last_7d"] = stats(day), stats(hist)
        row["route_changes_7d"] = [{"at": _ts(h.ts), "change": h.changed, "networks": h.asns} for h in hist if h.changed][-10:]
        out["from_pollers"].append(row)
    out["open_alerts"] = [_alert_row(a) for a in s.scalars(select(Alert).where(Alert.ref.like(f"path:{p.id}:%"),
                                                                              Alert.state != "resolved"))]
    return out


# ---- speed tests, pollers, integrations
@tool("speed_tests", "Internet speed test results per ISP: the latest and 7-day averages of download, upload, latency "
      "and loss, plus the most recent tests.", {"days": {"type": "integer"}, "isp": {"type": "string"}})
def speed_tests(s: Session, ctx: Context, days: int = 7, isp: str = "") -> dict[str, Any]:
    from . import speedtest
    names = _pollers(s)
    summary = []
    for g in speedtest.isp_summary(s, None, days=_int(days, 7, 1, 90)):
        if isp and isp.lower() not in g["isp"].lower():
            continue
        r = g["latest"]
        summary.append({"isp": g["isp"], "tests": g["n"], "avg_down_mbps": g["avg_down"], "avg_up_mbps": g["avg_up"],
                        "avg_ping_ms": g["avg_ping"], "latest": {"at": _ts(r.ts), "down_mbps": r.download_mbps,
                                                                 "up_mbps": r.upload_mbps, "ping_ms": r.ping_ms,
                                                                 "jitter_ms": r.jitter_ms, "loss_pct": r.loss_pct,
                                                                 "poller": names.get(r.poller_id)}})
    q = select(SpeedTest).order_by(SpeedTest.ts.desc()).limit(15)
    if isp:
        q = q.where(SpeedTest.isp.ilike(f"%{isp}%"))
    recent = [{"at": _ts(r.ts), "isp": r.isp, "poller": names.get(r.poller_id), "lane": r.lane, "ok": r.ok, "error": r.error,
               "down_mbps": r.download_mbps, "up_mbps": r.upload_mbps, "ping_ms": r.ping_ms, "loss_pct": r.loss_pct}
              for r in s.scalars(q)]
    return {"by_isp": summary, "recent": recent, "url": "/speedtests"}


@tool("list_pollers", "The pollers (agents on each LAN that do the polling): connected or not, last seen, version, "
      "group and how long their last cycle took.")
def list_pollers(s: Session, ctx: Context) -> dict[str, Any]:
    conns = ctx.connected
    rows = s.scalars(select(Poller).options(selectinload(Poller.group)).where(Poller.revoked.is_(False)).order_by(Poller.name)).all()
    return {"pollers": [{"name": p.name, "connected": p.id in conns, "last_seen": _ts(p.last_seen), "hostname": p.hostname,
                         "version": p.version, "group": p.group.name if p.group else None,
                         "last_cycle_s": round(p.last_cycle_ms / 1000, 1) if p.last_cycle_ms else None,
                         "devices": s.scalar(select(func.count(Device.id)).where(Device.poller_id == p.id)) or 0}
                        for p in rows], "url": "/pollers"}


def _integration_row(i: Integration) -> dict[str, Any]:
    data = i.data or {}
    return {"id": i.id, "name": i.name, "kind": i.kind, "enabled": i.enabled, "status": i.status,
            "last_sync": _ts(i.last_sync), "last_error": (i.last_error or "")[:300] or None, "objects": i.object_count,
            "sections": sorted(k for k, v in data.items() if k not in ("type",) and v not in (None, [], {})),
            "url": f"/integrations/{i.id}/overview"}


@tool("list_integrations", "API integrations (Zscaler, Cisco FTD, Meraki, UniFi, Palo Alto, FortiGate, Cloudflare, "
      "Netskope, Proxmox...) with their sync status, last error and the data sections each one holds.")
def list_integrations(s: Session, ctx: Context) -> dict[str, Any]:
    return {"integrations": [_integration_row(i) for i in s.scalars(select(Integration).order_by(Integration.name))]}


@tool("integration_data", "The latest data an integration synced, one section at a time. Zscaler sections include zia "
      "(locations, GRE/IPsec tunnels), zpa (App Connectors), zdx (app experience scores), zcc (Client Connector fleet), "
      "devgroups, ztb and ai. Cisco FTD sections include devices, interfaces, tunnels (site-to-site VPN status), "
      "gateways, ha, vpn_users and licenses. Call without section to see what an integration has.",
      {"integration": {"type": "string", "description": "Integration id, name or kind (e.g. zscaler, ftd)"},
       "section": {"type": "string"},
       "match": {"type": "string", "description": "Only list items containing this text, e.g. a site or tunnel name"}},
      ("integration",))
def integration_data(s: Session, ctx: Context, integration: str = "", section: str = "", match: str = "") -> dict[str, Any]:
    ref = str(integration or "").strip()
    rows = s.scalars(select(Integration).order_by(Integration.name)).all()
    found = [i for i in rows if ref.isdigit() and i.id == int(ref)] or \
        [i for i in rows if i.name.lower() == ref.lower()] or [i for i in rows if i.kind.lower() == ref.lower()] or \
        [i for i in rows if ref.lower() in i.name.lower()]
    if len(found) != 1:
        return _not_found("integration", ref, found, _integration_row) if found else \
            {"error": f"No integration matches {ref!r}.", "integrations": [_integration_row(i) for i in rows]}
    i = found[0]
    data = i.data or {}
    if not section:
        return {**_integration_row(i), "section_sizes": {k: (len(v) if isinstance(v, (list, dict)) else 1)
                                                         for k, v in data.items() if k != "type"}}
    if section not in data:
        return {"error": f"{i.name} has no section {section!r}.", "sections": _integration_row(i)["sections"]}
    value = data[section]
    if match:
        needle = str(match).lower()

        def keep(v):
            if isinstance(v, list):
                return [x for x in v if needle in json.dumps(x, default=str).lower()]
            if isinstance(v, dict):
                return {k: keep(x) for k, x in v.items()}
            return v
        value = keep(value)
    return {"integration": i.name, "kind": i.kind, "status": i.status, "last_sync": _ts(i.last_sync), "section": section,
            "data": value, "url": f"/integrations/{i.id}/overview"}


# ------------------------------------------------------------------ snapshot
def snapshot(s: Session, ctx: Context, detail: bool = False) -> dict[str, Any]:
    """A compact picture of the network for the system prompt, so the model has context before calling any tool."""
    devs = dict(s.execute(select(Device.status, func.count(Device.id)).where(Device.disabled.is_(False)).group_by(Device.status)).all())
    alerts = dict(s.execute(select(Alert.severity, func.count(Alert.id)).where(Alert.state == "open").group_by(Alert.severity)).all())
    pollers = s.scalars(select(Poller).where(Poller.revoked.is_(False))).all()
    conns = ctx.connected
    integ = dict(s.execute(select(Integration.status, func.count(Integration.id)).where(Integration.enabled.is_(True))
                           .group_by(Integration.status)).all())
    out: dict[str, Any] = {
        "devices_by_status": devs, "open_alerts_by_severity": alerts,
        "pollers": {"total": len(pollers), "connected": sum(1 for p in pollers if p.id in conns),
                    "offline": [p.name for p in pollers if p.id not in conns][:10]},
        "integrations_by_status": integ,
        "path_probes": s.scalar(select(func.count(PathProbe.id)).where(PathProbe.enabled.is_(True))) or 0,
    }
    down = s.scalars(select(Device).where(Device.status == "down", Device.disabled.is_(False)).order_by(Device.status_since.desc())
                     .limit(10)).all()
    if down:
        out["down_devices"] = [{"name": d.hostname, "since": _ts(d.status_since), "reason": d.status_reason} for d in down]
    top = s.scalars(select(Alert).options(selectinload(Alert.device)).where(Alert.state == "open")
                    .order_by((Alert.severity == "crit").desc(), Alert.opened_at.desc()).limit(10 if detail else 6)).all()
    if top:
        out["latest_open_alerts"] = [{"title": a.title, "severity": a.severity, "opened": _ts(a.opened_at)} for a in top]
    failing = s.scalars(select(Integration).where(Integration.enabled.is_(True), Integration.status.in_(("error", "partial")))).all()
    if failing:
        out["integrations_with_problems"] = [{"name": i.name, "kind": i.kind, "status": i.status,
                                              "error": (i.last_error or "")[:160]} for i in failing[:8]]
    if detail:
        out["device_types"] = dict(s.execute(select(Device.type, func.count(Device.id)).group_by(Device.type)).all())
        out["sites"] = [n for n in s.scalars(select(Site.name).order_by(Site.name).limit(40))]
    return out


# lookups over what the assistant has learned (baselines, digests, lessons, notes) register themselves here
from . import assistant_learn  # noqa: E402,F401
