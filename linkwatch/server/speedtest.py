"""Scheduled internet speed tests: per-poller settings, ingest, ISP labelling, data caps and the series for charts.

Each poller runs librespeed-cli on its own schedule (see linkwatch/poller/speedtest.py). A poller has one or more
*lanes*: the default route, or a source address the gateway routes out a particular WAN. Every result is filed under
an ISP, worked out in this order (the first that answers wins):

1. the ISP typed for that lane;
2. a provider label for an IP range (shared with Settings > Internet providers) holding the public address;
3. a provider label for the address's network (AS number), e.g. "AS22616 = Zscaler" for every Zscaler egress address;
4. the map: a gateway WAN whose address is the public address the test server saw;
5. the network that announces the address (origin AS holder from RIPEstat, cached 30 days):
   "SPACEX-STARLINK - SpaceX Services, Inc." reads Starlink, "ZSCALER-SJC - Zscaler, Inc." reads Zscaler;
6. the cached RDAP lookup of that address (the same cache the map uses);
7. the network owner the speed test server reported, when it reports one.

Results already stored are labelled again when the labels change, and results still unlabelled are retried when the
Speed tests page is opened (a few lookups at a time).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from . import events
from . import isp as ispmod
from .db import get_setting, set_setting
from .models import Poller, SpeedTest, utcnow

log = logging.getLogger("linkwatch.speedtest")

INTERVALS = {1: "Every hour", 2: "Every 2 hours", 3: "Every 3 hours", 4: "Every 4 hours", 6: "Every 6 hours",
             8: "Every 8 hours", 12: "Every 12 hours", 24: "Once a day"}
JITTERS = {0: "None", 10: "± 10 minutes", 20: "± 20 minutes", 30: "± 30 minutes", 60: "± 1 hour"}
DURATIONS = {5: "5 seconds (light)", 10: "10 seconds", 15: "15 seconds (librespeed default)"}
DEFAULTS: dict[str, Any] = {"enabled": False, "interval_h": 6, "jitter_min": 20, "server_ids": [], "server_json": "",
                            "cycle": "all",
                            "lanes": [{"source": "", "isp": "", "duration": 10, "cap_gb": None, "no_upload": False, "off": False}]}
CYCLES = {"all": "All lanes back to back, every interval", "rotate": "One lane at a time, taking turns across the interval"}
SOURCE_SETTING = "speedtest_source_poller"   # poller id whose results the dashboard and page show by default
IFNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}$")
MAX_LANES = 4
KEEP_DAYS = 400
METRICS = {"download": ("download_mbps", "Download", "Mbps"), "upload": ("upload_mbps", "Upload", "Mbps"),
           "latency": ("ping_ms", "Latency", "ms"), "jitter": ("jitter_ms", "Jitter", "ms"), "loss": ("loss_pct", "Packet loss", "%")}
RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30), "90d": timedelta(days=90),
          "6h": timedelta(days=2)}           # the dashboard's 6h choice: too short for tests every few hours
PALETTE = ["var(--s1)", "var(--s2)", "#d97706", "#db2777", "#0d9488", "#7c3aed", "#64748b", "#65a30d"]   # --s3 is only set in dark themes
UNKNOWN = "Unknown ISP"


# ------------------------------------------------------------------ settings
def settings(p: Poller) -> dict[str, Any]:
    """The poller's speed test settings with defaults filled in."""
    cur = p.speedtest if isinstance(p.speedtest, dict) else {}
    out = {**DEFAULTS, **{k: v for k, v in cur.items() if k in DEFAULTS}}
    out["lanes"] = [dict(DEFAULTS["lanes"][0], **ln) for ln in (cur.get("lanes") or DEFAULTS["lanes"]) if isinstance(ln, dict)] \
        or [dict(DEFAULTS["lanes"][0])]
    return out


def lane_key(lane: dict) -> str:
    return str(lane.get("source") or "").strip() or "default"


def read_form(form) -> tuple[dict[str, Any], list[str]]:
    """Settings from the speed test form. Returns (settings, problems)."""
    problems: list[str] = []

    def pick(name: str, choices: dict, default: int) -> int:
        try:
            v = int(form.get(name) or default)
        except (TypeError, ValueError):
            return default
        return v if v in choices else default

    cfg: dict[str, Any] = {"enabled": form.get("enabled") is not None, "interval_h": pick("interval_h", INTERVALS, 6),
                           "jitter_min": pick("jitter_min", JITTERS, 20),
                           "cycle": form.get("cycle") if form.get("cycle") in CYCLES else "all"}
    ids = []
    for tok in re.split(r"[\s,]+", str(form.get("server_ids") or "").strip()):
        if not tok:
            continue
        if tok.isdigit() and 0 < int(tok) < 100000:
            ids.append(int(tok))
        else:
            problems.append(f"Server IDs are numbers from librespeed-cli --list; {tok!r} isn't one.")
    cfg["server_ids"] = ids[:10]
    sj = str(form.get("server_json") or "").strip()[:300]
    if sj and (urlparse(sj).scheme not in ("http", "https") or not urlparse(sj).hostname):
        problems.append("The server list must be an http:// or https:// URL to a LibreSpeed servers JSON file.")
    cfg["server_json"] = sj
    lanes, seen = [], set()
    for i in range(MAX_LANES):
        src = str(form.get(f"lane{i}_source") or "").strip()
        label = str(form.get(f"lane{i}_isp") or "").strip()[:80]
        cap_raw = str(form.get(f"lane{i}_cap_gb") or "").strip()
        if not (src or label or cap_raw):
            continue                       # an empty row; "default" in the source tests the default route
        if src and src.lower() != "default":
            try:
                src = str(ipaddress.ip_address(src))
            except ValueError:
                if not IFNAME.match(src):
                    problems.append(f"Lane {i + 1}: the source must be an IP address on the poller host (192.168.20.5) "
                                    "or an interface name (ens192.20).")
                    continue
        else:
            src = ""
        key = src or "default"
        if key in seen:
            problems.append(f"Lane {i + 1}: two lanes use {'the default route' if key == 'default' else key}.")
            continue
        seen.add(key)
        cap = None
        if cap_raw:
            try:
                cap = float(cap_raw)
                if not 0 < cap <= 100000:
                    raise ValueError
            except ValueError:
                problems.append(f"Lane {i + 1}: the monthly cap is a number of GB, such as 50.")
                cap = None
        dur = pick(f"lane{i}_duration", DURATIONS, 10)
        lanes.append({"source": src, "isp": label, "duration": dur, "cap_gb": cap,
                      "no_upload": form.get(f"lane{i}_no_upload") is not None, "off": form.get(f"lane{i}_off") is not None})
    if lanes and all(ln["off"] for ln in lanes):
        problems.append("Every lane is paused. Turn off scheduled tests instead, or un-pause a lane.")
    cfg["lanes"] = lanes or [dict(DEFAULTS["lanes"][0])]
    return cfg, problems


# ------------------------------------------------------------------ interfaces
def _clean_ifaces(found) -> list[dict[str, Any]]:
    out = []
    for i in found if isinstance(found, list) else []:
        if not isinstance(i, dict) or not IFNAME.match(str(i.get("name") or "")):
            continue
        row = {"name": str(i["name"]), "ipv4": None, "public_ip": None, "up": bool(i.get("up"))}
        for k in ("ipv4", "public_ip"):
            try:
                row[k] = str(ipaddress.ip_address(str(i.get(k)))) if i.get(k) else None
            except ValueError:
                pass
        out.append(row)
    return out[:16]


def store_interfaces(s: Session, poller: Poller, found, probed: bool) -> list[dict[str, Any]]:
    """Save the interfaces a poller reported. ``probed``: it also looked up each one's public address (Detect
    interfaces), so the provider is worked out here. A plain report (on connect) keeps the last detection for
    interfaces whose address hasn't changed."""
    rows = _clean_ifaces(found)
    old = {i["name"]: i for i in (poller.interfaces or {}).get("list") or [] if isinstance(i, dict)}
    for r in rows:
        if probed:
            asn, holder = network(s, r["public_ip"], budget=4)
            r["asn"], r["as_name"] = asn, (holder or "")[:120] or None
            r["isp"] = resolve_isp(s, None, r["public_ip"], None, asn=asn, holder=holder)[0] if r["public_ip"] else None
            if r["isp"] == UNKNOWN:
                r["isp"] = None
        else:
            prev = old.get(r["name"])
            if prev and prev.get("ipv4") == r["ipv4"]:
                r.update({k: prev.get(k) for k in ("public_ip", "asn", "as_name", "isp")})
    cur = dict(poller.interfaces or {})
    cur["list"] = rows
    cur["seen_at"] = utcnow().isoformat(timespec="seconds")
    if probed:
        cur["probed_at"] = cur["seen_at"]
    poller.interfaces = cur
    return rows


def lanes_from_interfaces(cfg: dict[str, Any], picks: list[tuple[str, str]]) -> dict[str, Any]:
    """Settings with one lane per chosen interface, ISP name as typed, keeping each existing lane's other options.
    The lanes take turns, so each ISP is tested in its own slot of the interval."""
    old = {lane_key(ln): ln for ln in cfg.get("lanes") or []}
    lanes = []
    for name, isp_name in picks[:MAX_LANES]:
        base = dict(old.get(name) or DEFAULTS["lanes"][0])
        base.update({"source": name, "isp": isp_name[:80], "off": False})
        lanes.append(base)
    return {**cfg, "lanes": lanes or cfg.get("lanes") or [dict(DEFAULTS["lanes"][0])], "cycle": "rotate" if len(lanes) > 1 else cfg.get("cycle", "all")}


# ------------------------------------------------------------------ data caps
def month_start(now: datetime | None = None) -> datetime:
    now = now or utcnow()
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def month_usage(s: Session, poller_id: int) -> dict[str, int]:
    """Bytes used by speed tests this calendar month (UTC), per lane."""
    rows = s.execute(select(SpeedTest.lane, func.sum(SpeedTest.bytes_used))
                     .where(SpeedTest.poller_id == poller_id, SpeedTest.ts >= month_start())
                     .group_by(SpeedTest.lane)).all()
    return {lane: int(n or 0) for lane, n in rows}


def avg_bytes(s: Session, poller_id: int, lane: str) -> int | None:
    rows = s.scalars(select(SpeedTest.bytes_used).where(SpeedTest.poller_id == poller_id, SpeedTest.lane == lane,
                                                        SpeedTest.ok.is_(True), SpeedTest.bytes_used.is_not(None))
                     .order_by(SpeedTest.ts.desc()).limit(10)).all()
    return int(sum(rows) / len(rows)) if rows else None


def projection(cfg: dict, lane: dict, per_test: int | None) -> int | None:
    """Bytes a month at this schedule, from the average of recent tests."""
    if per_test is None:
        return None
    return int(per_test * (30 * 24 / max(1, cfg["interval_h"])))


def poller_config(s: Session, poller: Poller) -> dict[str, Any]:
    """What the poller gets in its config: schedule, server choice and lanes, with lanes over their cap blocked."""
    cfg = settings(poller)
    used = month_usage(s, poller.id)
    lanes = []
    for ln in cfg["lanes"]:
        if ln.get("off"):
            continue                       # paused: not tested, not even by Run now
        key = lane_key(ln)
        out = {"key": key, "source": ln["source"] or None, "duration": ln["duration"], "no_upload": bool(ln["no_upload"])}
        if ln.get("cap_gb"):
            cap = int(float(ln["cap_gb"]) * 1e9)
            out["budget_bytes"] = max(0, cap - used.get(key, 0))
            if used.get(key, 0) >= cap:
                out["blocked"] = True
                out["blocked_reason"] = f"Monthly data cap of {float(ln['cap_gb']):g} GB reached"
        lanes.append(out)
    return {"enabled": cfg["enabled"], "interval_h": cfg["interval_h"], "jitter_min": cfg["jitter_min"], "cycle": cfg["cycle"],
            "server_ids": cfg["server_ids"], "server_json": cfg["server_json"], "lanes": lanes}


# ------------------------------------------------------------------ ISP labels
ASN_SETTING = "isp_asn_labels"        # [{"asn": 22616, "isp": "Zscaler"}, ...]


def asn_labels(s: Session) -> dict[int, str]:
    try:
        rows = json.loads(get_setting(s, ASN_SETTING) or "[]")
    except (TypeError, ValueError):
        return {}
    return {int(r["asn"]): str(r["isp"]) for r in rows if isinstance(r, dict) and str(r.get("asn", "")).isdigit() and r.get("isp")} \
        if isinstance(rows, list) else {}


def parse_labels(text: str) -> tuple[list[dict], list[dict], list[str]]:
    """'203.0.113.0/24 = Brightspeed Fiber' and 'AS22616 = Zscaler' lines -> (ranges, asn labels, bad lines)."""
    asns, other, bad = [], [], []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^AS\s*(\d{1,10})\s*(?:=|,|\t|\s)\s*(.+)$", line, re.IGNORECASE)
        if m:
            asns.append({"asn": int(m.group(1)), "isp": m.group(2).strip()[:80]})
        else:
            other.append(raw)
    ranges, bad_ranges = ispmod.parse_ranges("\n".join(other))
    return ranges, asns, bad + bad_ranges


def labels_text(s: Session) -> str:
    lines = [f"{r['cidr']} = {r['isp']}" for r in ispmod.ranges(s)]
    lines += [f"AS{a} = {n}" for a, n in sorted(asn_labels(s).items())]
    return "\n".join(lines)


def save_labels(s: Session, ranges: list[dict], asns: list[dict]) -> None:
    ispmod.set_ranges(s, ranges)
    set_setting(s, ASN_SETTING, json.dumps(asns))


def network(s: Session, ip: str | None, budget: int = 1) -> tuple[int | None, str | None]:
    """(origin AS, holder) for a public address, from the RIPEstat cache path probes use; looks up at most ``budget``."""
    if not ip or not ispmod.is_public(ip):
        return None, None
    from .paths import lookup
    try:
        row = lookup(s, [ip], budget=budget).get(ip)
    except Exception:  # noqa: BLE001 - labelling must never lose a result
        log.exception("AS lookup for %s failed", ip)
        return None, None
    return (row.asn, row.holder) if row is not None else (None, None)


def _owner(org: str | None) -> str:
    """'AS14593 Space Exploration Technologies Corporation' -> 'Starlink'."""
    return ispmod.tidy(re.sub(r"^AS\d+\s+", "", (org or "").strip()))


def map_isps(s: Session) -> dict[str, str]:
    """WAN address -> ISP from the map, for gateways that hold the public address themselves."""
    try:
        from .topology import build_map
        return {str(l["wan_ip"]).split("/")[0]: l["isp"] for l in build_map(s)["links"]
                if l.get("protocol") == "wan" and l.get("wan_ip") and l.get("isp")}
    except Exception:  # noqa: BLE001 - labelling must never lose a result
        log.exception("Could not read WAN ISPs from the map")
        return {}


def resolve_isp(s: Session, typed: str | None, public_ip: str | None, org: str | None,
                wan_isps: dict[str, str] | None = None, asn: int | None = None, holder: str | None = None,
                labels: dict[int, str] | None = None) -> tuple[str, str]:
    """(ISP, how) for one result; see the module docstring for the order. ``asn``/``holder`` come from ``network()``."""
    if typed:
        return typed, "manual"
    if public_ip:
        hit = ispmod.by_range(ispmod.ranges(s), public_ip)
        if hit:
            return hit, "range"
    if asn:
        hit = (asn_labels(s) if labels is None else labels).get(int(asn))
        if hit:
            return hit, "asn"
    if public_ip:
        hit = (map_isps(s) if wan_isps is None else wan_isps).get(public_ip)
        if hit:
            return hit, "map"
    if holder:
        from .paths import provider
        hit = ispmod.tidy(provider(holder))
        if hit:
            return hit, "network"
    if public_ip:
        hit = ispmod.cached(s, public_ip)
        if hit:
            return hit, "lookup"
    hit = _owner(org)
    if hit:
        return hit, "speedtest"
    return UNKNOWN, ""


def relabel(s: Session, budget: int = 8, only_unknown: bool = True, limit: int = 5000) -> int:
    """Work out the ISP again for stored results: after the labels change, or to retry ones still unknown.
    Looks up at most ``budget`` new addresses. Returns how many results changed."""
    q = select(SpeedTest).where((SpeedTest.public_ip.is_not(None)) | (SpeedTest.org.is_not(None)))
    if only_unknown:
        q = q.where((SpeedTest.isp.is_(None)) | (SpeedTest.isp == UNKNOWN) | (SpeedTest.asn.is_(None)))
    rows = s.scalars(q.order_by(SpeedTest.ts.desc()).limit(limit)).all()
    if not rows:
        return 0
    typed = {}
    for p in s.scalars(select(Poller)):
        for ln in settings(p)["lanes"]:
            if ln.get("isp"):
                typed[(p.id, lane_key(ln))] = ln["isp"]
    wan, labels, changed = None, asn_labels(s), 0
    nets: dict[str, tuple] = {}
    for r in rows:
        if r.public_ip and r.public_ip not in nets:
            nets[r.public_ip] = network(s, r.public_ip, budget=1 if budget > 0 else 0)
            budget -= 1
        asn, holder = nets.get(r.public_ip or "", (None, None))
        if r.public_ip and wan is None:
            wan = map_isps(s)
        name, how = resolve_isp(s, typed.get((r.poller_id, r.lane)), r.public_ip, r.org, wan or {}, asn, holder, labels)
        if (name, how, asn, holder) != (r.isp, r.isp_source, r.asn, r.as_name):
            r.isp, r.isp_source = name, how
            r.asn, r.as_name = asn or r.asn, (holder or r.as_name or "")[:255] or None
            changed += 1
    return changed


def unlabelled(s: Session, days: int = 90) -> list[dict[str, Any]]:
    """Public addresses whose results were labelled automatically (or not at all), for the quick-label table."""
    rows = s.execute(select(SpeedTest.public_ip, SpeedTest.asn, SpeedTest.as_name, SpeedTest.isp, SpeedTest.isp_source,
                            func.count(SpeedTest.id), func.max(SpeedTest.ts))
                     .where(SpeedTest.public_ip.is_not(None), SpeedTest.ts >= utcnow() - timedelta(days=days),
                            SpeedTest.isp_source.notin_(("manual", "range", "asn")) | SpeedTest.isp_source.is_(None))
                     .group_by(SpeedTest.public_ip, SpeedTest.asn, SpeedTest.as_name, SpeedTest.isp, SpeedTest.isp_source)
                     .order_by(func.max(SpeedTest.ts).desc()).limit(20)).all()
    return [{"ip": ip, "asn": asn, "holder": holder, "isp": isp, "how": how, "n": n, "last": last}
            for ip, asn, holder, isp, how, n, last in rows]


# ------------------------------------------------------------------ ingest
def _num(v, lo: float = 0, hi: float = 1e6) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return round(max(lo, min(hi, f)), 3)


def ingest(s: Session, poller_id: int, item: dict[str, Any]) -> SpeedTest | None:
    from .ingest import from_epoch
    poller = s.get(Poller, poller_id)
    if poller is None:
        return None
    lane = item.get("lane") if isinstance(item.get("lane"), dict) else {}
    key = str(lane.get("key") or "default")[:64]
    cfg = settings(poller)
    conf = next((ln for ln in cfg["lanes"] if lane_key(ln) == key), {})
    ip = str(item.get("public_ip") or "")[:45] or None
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            ip = None
    server = item.get("server") if isinstance(item.get("server"), dict) else {}
    r = SpeedTest(poller_id=poller_id, ts=from_epoch(item.get("ts")), ok=bool(item.get("ok")), skipped=bool(item.get("skipped")),
                  error=str(item["error"])[:500] if item.get("error") else None,
                  trigger="manual" if item.get("trigger") == "manual" else "schedule", lane=key, public_ip=ip,
                  org=str(item.get("org") or "")[:120] or None, server=str(server.get("name") or "")[:120] or None,
                  server_url=str(server.get("url") or "")[:300] or None,
                  download_mbps=_num(item.get("download_mbps"), 0, 1e5), upload_mbps=_num(item.get("upload_mbps"), 0, 1e5),
                  ping_ms=_num(item.get("ping_ms"), 0, 1e5), jitter_ms=_num(item.get("jitter_ms"), 0, 1e5),
                  loss_pct=_num(item.get("loss_pct"), 0, 100),
                  latency_from=item.get("latency_from") if item.get("latency_from") in ("icmp", "http") else None,
                  duration_s=_num(item.get("duration_s"), 0, 3600))
    used = int(_num(item.get("bytes_sent"), 0, 1e12) or 0) + int(_num(item.get("bytes_received"), 0, 1e12) or 0)
    r.bytes_used = used or None
    if r.ok or ip or conf.get("isp"):
        r.asn, holder = network(s, ip)
        r.as_name = (holder or "")[:255] or None
        r.isp, r.isp_source = resolve_isp(s, conf.get("isp"), ip, r.org, asn=r.asn, holder=holder)
    before = month_usage(s, poller_id).get(key, 0)
    s.add(r)
    s.flush()
    cap = conf.get("cap_gb")
    if cap and used and before < cap * 1e9 <= before + used:
        events.log(s, "poller", f"Speed tests from {poller.name} on {r.isp or key} paused until next month: "
                                f"{(before + used) / 1e9:.1f} of {float(cap):g} GB used", "warn")
    return r


def prune(s: Session) -> None:
    s.execute(delete(SpeedTest).where(SpeedTest.ts < utcnow() - timedelta(days=KEEP_DAYS)))


# ------------------------------------------------------------------ views
def source_poller(s: Session) -> int | None:
    """The poller chosen as the source of truth for speed tests, if one is (and it still exists)."""
    v = get_setting(s, SOURCE_SETTING) or ""
    if not v.isdigit():
        return None
    p = s.get(Poller, int(v))
    return p.id if p is not None and not p.revoked else None


def effective_poller(s: Session, requested: int | None) -> int | None:
    """Which poller's results to show: None or -1 means the source of truth (all pollers if none is set), 0 means all."""
    if requested is None or requested < 0:
        return source_poller(s)
    return requested or None


def isp_summary(s: Session, poller_id: int | None = None, days: int = 30) -> list[dict[str, Any]]:
    """Per ISP: the latest good result, the 7-day averages and how many tests, newest ISPs included only if seen in
    ``days``. Sorted by name, so colours stay put."""
    q = select(SpeedTest).where(SpeedTest.ok.is_(True), SpeedTest.ts >= utcnow() - timedelta(days=days))
    if poller_id:
        q = q.where(SpeedTest.poller_id == poller_id)
    rows = s.scalars(q.order_by(SpeedTest.ts.desc())).all()
    week = utcnow() - timedelta(days=7)
    by: dict[str, dict[str, Any]] = {}
    for r in rows:
        name = r.isp or UNKNOWN
        g = by.setdefault(name, {"isp": name, "latest": r, "n": 0, "week": []})
        g["n"] += 1
        if r.ts >= week:
            g["week"].append(r)
    out = []
    for i, name in enumerate(sorted(by, key=lambda n: (n == UNKNOWN, n.lower()))):
        g = by[name]

        def avg(attr: str):
            vals = [getattr(x, attr) for x in g["week"] if getattr(x, attr) is not None]
            return sum(vals) / len(vals) if vals else None
        g.update({"key": series_key(name), "color": PALETTE[i % len(PALETTE)], "avg_down": avg("download_mbps"),
                  "avg_up": avg("upload_mbps"), "avg_ping": avg("ping_ms"), "kind": _kind(name)})
        g["spec"] = {"key": g["key"], "color": g["color"], "area": False}
        out.append(g)
    if out:
        from . import starlink        # the Starlink dish's live state next to its ISP's results
        found = starlink.for_isps(s, [g["isp"] for g in out])
        for g in out:
            g["starlink"] = found.get(g["isp"])
    return out


def _kind(name: str) -> str:
    from .topology import isp_kind
    return isp_kind(name)


def series_key(isp: str | None) -> str:
    """A stable key for an ISP's series in chart data: 'Starlink Satellite' -> 'starlink_satellite'."""
    return "isp_" + (re.sub(r"[^a-z0-9]+", "_", (isp or UNKNOWN).lower()).strip("_") or "unknown")


def series(s: Session, metric: str, range_: str, poller_id: int | None = None) -> dict[str, Any]:
    """One point per test, one series per ISP (keyed by ``series_key``); other ISPs' points are null there."""
    col = METRICS.get(metric, METRICS["download"])[0]
    q = select(SpeedTest.ts, SpeedTest.isp, getattr(SpeedTest, col)).where(
        SpeedTest.ok.is_(True), SpeedTest.ts >= utcnow() - RANGES.get(range_, RANGES["7d"]))
    if poller_id:
        q = q.where(SpeedTest.poller_id == poller_id)
    rows = s.execute(q.order_by(SpeedTest.ts)).all()
    keys = sorted({series_key(isp) for _, isp, _ in rows})
    out: dict[str, Any] = {"ts": [], **{k: [] for k in keys}}
    for ts, isp, v in rows:
        k = series_key(isp)
        out["ts"].append(ts.isoformat() + "Z")
        for kk in keys:
            out[kk].append(v if kk == k else None)
    return out
