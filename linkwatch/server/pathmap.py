"""The path map: the latest run of every path probe from every poller, with each hop's network, stats and location.

``build()`` returns the JSON that ``static/pathmap.js`` draws two ways: a topology (one tree per poller, hops that
paths share drawn once) and a geographic map (hops placed by geo-IP, see geoip.py; anycast addresses and admin
location overrides, see georules.py).
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import geoip, georules, overlays, paths
from .models import PathProbe, PathResult, Poller, utcnow

STATUS_ORDER = {"down": 0, "error": 1, "warn": 2, "unknown": 3, "up": 4}


def _latest_results(s: Session, probe_ids: list[int]) -> dict[tuple[int, int], tuple[PathResult | None, PathResult | None]]:
    """(probe, poller) -> (latest result, latest successful result), from the last two days."""
    out: dict[tuple[int, int], list] = {}
    if not probe_ids:
        return {}
    rows = s.scalars(select(PathResult).where(PathResult.probe_id.in_(probe_ids), PathResult.ts >= utcnow() - timedelta(days=2))
                     .order_by(PathResult.ts.desc()).limit(4000))
    for r in rows:
        cur = out.setdefault((r.probe_id, r.poller_id), [r, None])
        if cur[1] is None and r.ok:
            cur[1] = r
    return {k: (v[0], v[1]) for k, v in out.items()}


def _place(loc: dict | None) -> dict | None:
    if not loc:
        return None
    return {"city": loc.get("city"), "region": loc.get("region"), "country": loc.get("country"), "lat": loc["lat"], "lon": loc["lon"]}


def locate_path(hops: list[dict], geo: dict[str, dict], start: dict | None,
                rules: dict[str, dict] | None = None) -> list[tuple[dict | None, str | None]]:
    """A (place, how) per hop. A location override (Settings > Geo-IP) wins; anycast addresses are drawn where the
    path was before them (their geo-IP city is only where the block is registered); other public hops use their geo-IP
    city. Private, CGNAT and silent hops, and public hops the database can't place, sit with the hop before them (the
    poller for the first ones). If the poller itself can't be placed, hops before the first placed one take that
    hop's place. ``rules`` is {ip: georules.classify(...)} for the addresses that have one."""
    rules = rules or {}
    out: list[tuple[dict | None, str | None]] = []
    prev, prev_how = start, "poller"
    for h in hops:
        rule = rules.get(h["ip"]) if h["ip"] else None
        g = geo.get(h["ip"]) if h["ip"] else None
        if rule and rule["kind"] == "place":
            prev, prev_how = dict(rule["place"]), "override"
            out.append((prev, prev_how))
        elif rule and rule["kind"] == "anycast":
            out.append((prev, "anycast"))
        elif g:
            prev, prev_how = _place(g), "geo-" + g.get("src", "file")
            out.append((prev, prev_how))
        else:
            out.append((prev, ("poller" if prev_how == "poller" else "previous") if prev else None))
    if start is None:
        first = next((i for i, (p, how) in enumerate(out) if p is not None), None)
        if first is not None:
            for i in range(first):
                out[i] = (out[first][0], "anycast" if out[i][1] == "anycast" else "next")
    return out


def build(s: Session, config, poller_id: int = 0, budget: int = 8) -> dict[str, Any]:
    pollers = {p.id: p for p in s.scalars(select(Poller))}
    probes = list(s.scalars(select(PathProbe).order_by(PathProbe.name)))
    latest = _latest_results(s, [p.id for p in probes])
    runs = []
    for p in probes:
        for pid in p.poller_ids or []:
            if poller_id and pid != poller_id:
                continue
            r, ok = latest.get((p.id, pid), (None, None))
            runs.append((p, pid, r, ok))
    ips = [h["ip"] for _, _, _, ok in runs if ok for h in (ok.hops or []) if h["ip"]]
    cache = paths.lookup(s, ips, budget=0)
    poller_ips = {pid: pollers[pid].last_ip for _, pid, _, _ in runs if pid in pollers and pollers[pid].last_ip}
    geo = geoip.locate(s, config, ips + [ip.split(",")[0].strip() for ip in poller_ips.values()], budget=budget)
    tunnels = overlays.tunnel_index(s)
    admin_rules = georules.load(s)
    rules = {}
    for ip in set(ips) | {ip.split(",")[0].strip() for ip in poller_ips.values()}:
        hit = georules.classify(ip, admin_rules, paths.network_of(ip, cache)["asn"])
        if hit:
            rules[ip] = hit

    out_pollers: dict[int, dict] = {}
    for pid in {pid for _, pid, _, _ in runs}:
        po = pollers.get(pid)
        ip = (poller_ips.get(pid) or "").split(",")[0].strip()
        pin = rules.get(ip) if ip and rules.get(ip, {}).get("kind") == "place" else None
        place = pin["place"] if pin else (_place(geo.get(ip)) if ip else None)
        out_pollers[pid] = {"id": pid, "name": po.name if po else f"poller {pid}", "place": place,
                            "how": "override" if pin else "geo" if place else None, "online": bool(po and po.last_seen and utcnow() - po.last_seen < timedelta(minutes=10))}
    out_probes = []
    for p, pid, r, ok in runs:
        st = _status(r, p)
        hops = (ok.hops if ok else None) or []
        start = out_pollers[pid]["place"]
        places = locate_path(hops, geo, start, rules)
        found = overlays.detect(hops, cache, ok.mtu if ok else None, tunnels)["findings"] if hops else []
        rows = []
        for i, h in enumerate(hops):
            net = paths.network_of(h["ip"], cache)
            place, how = places[i]
            rule = rules.get(h["ip"]) if h["ip"] else None
            anycast = {"name": rule["name"], "registered": _place(geo.get(h["ip"]))} if rule and rule["kind"] == "anycast" else None
            rows.append({k: h.get(k) for k in ("n", "ip", "loss", "sent", "last", "avg", "best", "worst", "stdev", "jitter")} | {
                "net": {"key": net["key"], "asn": net["asn"], "name": net["name"], "prefix": net["prefix"]},
                "health": paths.hop_health(hops, i), "delta": paths.hop_delta(hops, i), "place": place, "how": how, "anycast": anycast})
        if start is None and rows and rows[0]["place"] and out_pollers[pid]["place"] is None:
            out_pollers[pid]["place"], out_pollers[pid]["how"] = rows[0]["place"], "first hop"
        out_probes.append({
            "id": p.id, "key": f"{p.id}:{pid}", "name": p.name, "target": p.target, "poller": pid, "status": st,
            "enabled": p.enabled, "ts": (ok.ts.isoformat() + "Z") if ok else None, "failed": bool(r and not r.ok),
            "error": r.error if r and not r.ok else None, "loss": ok.loss_pct if ok else None, "avg": ok.avg_ms if ok else None,
            "jitter": ok.jitter_ms if ok else None, "pmtu": (ok.mtu or {}).get("pmtu") if ok else None,
            "hops": rows, "overlays": [{"from": f["from_n"], "to": f["to_n"], "tag": f["tag"], "kind": f["kind"], "label": f["label"],
                                        "confidence": f["confidence"], "why": (f.get("evidence") or [""])[0]}
                                       for f in found if not f.get("informational")]})
    out_probes.sort(key=lambda x: (out_pollers[x["poller"]]["name"].lower(), x["name"].lower()))
    srcs = {r["how"] for x in out_probes for r in x["hops"]}
    return {"pollers": sorted(out_pollers.values(), key=lambda x: x["name"].lower()), "probes": out_probes,
            "geo": {"file": "geo-file" in srcs, "online": "geo-online" in srcs,
                    "unplaced": sum(1 for x in out_probes for r in x["hops"] if r["place"] is None),
                    "public": sum(1 for x in out_probes for r in x["hops"] if r["net"]["asn"])}}


def _status(r: PathResult | None, probe: PathProbe) -> str:
    from .path_views import status
    return status(r, probe)
