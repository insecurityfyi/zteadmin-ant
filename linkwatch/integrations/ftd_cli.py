"""Parsers for the text output of Cisco Secure Firewall Threat Defense (FTD) show commands.

FDM's ``POST /action/command`` and FMC's ``GET .../operational/commands`` both return the plain text an FTD prints at
its CLI, which is the same as an ASA's. These read that text defensively: a line they don't recognise is skipped.
"""
from __future__ import annotations

import re
from typing import Any

_PAIR = re.compile(r"([A-Za-z][\w /().-]*?)\s*:\s*(.*?)(?=\s{2,}[A-Za-z][\w /().-]*?\s*:\s|\s*$)")
_UNITS = {"year": 31536000, "yr": 31536000, "week": 604800, "wk": 604800, "day": 86400, "hour": 3600, "hr": 3600,
          "min": 60, "minute": 60, "sec": 1, "second": 1}


def mac_colons(v: str | None) -> str | None:
    """Cisco's dotted MAC (0050.56b3.1a2b) -> 00:50:56:b3:1a:2b. Other forms are passed through lower-cased."""
    if not v:
        return None
    hexes = re.sub(r"[^0-9a-fA-F]", "", v)
    if len(hexes) != 12 or not hexes.strip("0"):
        return None
    return ":".join(hexes[i:i + 2] for i in range(0, 12, 2)).lower()


def mask_bits(mask: Any) -> int | None:
    """'255.255.255.0' or '24' -> 24."""
    t = str(mask or "").strip()
    if t.isdigit():
        n = int(t)
        return n if 0 <= n <= 128 else None
    try:
        parts = [int(x) for x in t.split(".")]
    except ValueError:
        return None
    if len(parts) != 4 or any(not 0 <= p <= 255 for p in parts):
        return None
    bits = "".join(f"{p:08b}" for p in parts)
    return bits.count("1") if "01" not in bits else None


def pairs(line: str) -> dict[str, str]:
    """'Bytes Tx     : 123      Bytes Rx     : 456' -> {'bytes tx': '123', 'bytes rx': '456'}."""
    return {k.strip().lower(): v.strip() for k, v in _PAIR.findall(line) if k.strip()}


def _num(v: Any) -> float | None:
    try:
        return float(str(v).replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def uptime_seconds(text: str | None) -> int | None:
    """'12 days 3 hours', '1d 2h:03m:04s', '3 hours 5 mins' -> seconds."""
    if not text:
        return None
    m = re.search(r"(\d+)d\s*(\d+)h:(\d+)m:(\d+)s", text)
    if m:
        d, h, mi, s = (int(x) for x in m.groups())
        return ((d * 24 + h) * 60 + mi) * 60 + s
    total = 0
    for n, unit in re.findall(r"(\d+)\s*([a-zA-Z]+)", text):
        u = unit.lower().rstrip("s") or unit.lower()
        mult = _UNITS.get(u) or _UNITS.get(u[:3])
        if mult:
            total += int(n) * mult
    return total or None


# ------------------------------------------------------------------ show interface
_IF_HEAD = re.compile(r'^Interface\s+(\S+)\s+"([^"]*)",\s+is\s+(administratively down|up|down)(?:\s*\([^)]*\))?,\s+line protocol is\s+(\w+)',
                      re.IGNORECASE)


def show_interface(text: str) -> list[dict[str, Any]]:
    """Every interface in ``show interface``: name, nameif, state, MAC, address, VLAN, tunnel endpoints and counters."""
    out: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        h = _IF_HEAD.match(line)
        if h:
            admin_down = h.group(3).lower().startswith("admin")
            cur = {"hw": h.group(1), "nameif": h.group(2) or None, "admin": "down" if admin_down else "up",
                   "oper": "up" if h.group(3).lower() == "up" and h.group(4).lower() == "up" else "down",
                   "_stats": False}
            out.append(cur)
            continue
        if cur is None or not line:
            continue
        low = line.lower()
        if low.startswith(("traffic statistics for", "control point interface states")):
            cur["_stats"] = True          # later counter blocks repeat the totals in other units; keep the first
            continue
        if m := re.search(r"MAC address ([0-9a-fA-F.:-]+)(?:,\s*MTU\s+(\d+))?", line):
            cur.setdefault("mac", mac_colons(m.group(1)))
            if m.group(2):
                cur["mtu"] = int(m.group(2))
        elif m := re.search(r"IP address ([\d.]+), subnet mask ([\d.]+)", line):
            cur["ip"], cur["mask"] = m.group(1), m.group(2)
        elif m := re.search(r"IP address ([0-9a-fA-F:]+:[0-9a-fA-F:]*)/(\d+)", line):
            cur.setdefault("ipv6", f"{m.group(1)}/{m.group(2)}")
        elif m := re.search(r"VLAN identifier (\d+)", line):
            cur["vlan"] = int(m.group(1))
        elif m := re.search(r"Description:\s*(.+)", line):
            cur["description"] = m.group(1).strip()
        elif m := re.search(r"\bBW (\d+) (Mbps|Gbps|Kbps)", line):
            n = int(m.group(1))
            cur["speed_mbps"] = n * 1000 if m.group(2) == "Gbps" else n // 1000 if m.group(2) == "Kbps" else n
        elif m := re.search(r"Destination IP address:\s*([\d.:a-fA-F]+)", line):
            cur["tunnel_dst"] = m.group(1)
        elif m := re.search(r"Source interface:\s*(\S+)(?:\s+IP address:\s*([\d.:a-fA-F]+))?", line):
            cur["tunnel_src_if"], cur["tunnel_src"] = m.group(1), m.group(2)
        elif m := re.search(r"Mode:\s*(ipsec|gre)\b", line, re.IGNORECASE):
            cur["tunnel_mode"] = m.group(1).lower()
        elif not cur["_stats"] and (m := re.match(r"(\d+) packets input, (\d+) bytes", line)):
            cur["in_packets"], cur["in_bytes"] = int(m.group(1)), int(m.group(2))
        elif not cur["_stats"] and (m := re.match(r"(\d+) packets output, (\d+) bytes", line)):
            cur["out_packets"], cur["out_bytes"] = int(m.group(1)), int(m.group(2))
        elif not cur["_stats"] and (m := re.match(r"(\d+) input errors", line)):
            cur["in_errors"] = int(m.group(1))
        elif not cur["_stats"] and (m := re.match(r"(\d+) output errors", line)):
            cur["out_errors"] = int(m.group(1))
    for c in out:
        c.pop("_stats", None)
        if c["hw"].lower().startswith("tunnel") and "tunnel_mode" not in c:
            c["tunnel_mode"] = "ipsec"          # an FTD Tunnel interface is a VTI, which is always IPsec
    return out


def show_ip(text: str) -> dict[str, dict[str, Any]]:
    """``show ip`` (show ip address): hardware name -> {nameif, ip, mask, method}. Prefers the 'Current' table."""
    sections = re.split(r"(?im)^\s*current ip addresses:\s*$", text or "")
    body = sections[-1]
    out: dict[str, dict[str, Any]] = {}
    for line in body.splitlines():
        parts = line.split()
        if len(parts) >= 4 and re.fullmatch(r"[\d.]+", parts[2]) and re.fullmatch(r"[\d.]+", parts[3]):
            out[parts[0]] = {"nameif": parts[1], "ip": parts[2], "mask": parts[3], "method": parts[4] if len(parts) > 4 else None}
    return out


# ------------------------------------------------------------------ system
def cpu_usage(text: str) -> float | None:
    """'CPU utilization for 5 seconds = 3%; 1 minute: 2%; 5 minutes: 2%' -> the 1-minute figure."""
    m = re.search(r"1 minute:\s*([\d.]+)%", text or "") or re.search(r"5 seconds\s*=\s*([\d.]+)%", text or "")
    return float(m.group(1)) if m else None


def memory_used(text: str) -> float | None:
    """'Used memory: 123 bytes (34%)' -> 34.0. Newer builds print 'Used memory: ... ( 34%)'."""
    m = re.search(r"Used memory:\s*[\d,]+\s*bytes\s*\(\s*([\d.]+)%\)", text or "", re.IGNORECASE)
    if m:
        return float(m.group(1))
    free = re.search(r"Free memory:\s*([\d,]+)", text or "", re.IGNORECASE)
    total = re.search(r"Total memory:\s*([\d,]+)", text or "", re.IGNORECASE)
    if free and total and _num(total.group(1)):
        return round(100.0 * (1 - _num(free.group(1)) / _num(total.group(1))), 1)
    return None


def conn_count(text: str) -> tuple[int | None, int | None]:
    """'1234 in use, 56789 most used' -> (1234, 56789)."""
    m = re.search(r"(\d+)\s+in use,\s*(\d+)\s+most used", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else (None, None)


def show_version(text: str) -> dict[str, Any]:
    t = text or ""
    out: dict[str, Any] = {}
    if m := re.search(r"Model\s*:\s*(.+?)\s+Version\s+([\w.()\- ]+?)\s*(?:\(Build\s*(\d+)\))?\s*$", t, re.MULTILINE):
        out["model"], out["version"] = m.group(1).strip(), m.group(2).strip()
        if m.group(3):
            out["build"] = m.group(3)
    if m := re.search(r"^\s*(\S+)\s+up\s+(.+?)\s*$", t, re.MULTILINE):
        out["hostname"], out["uptime"] = m.group(1), m.group(2)
        out["uptime_s"] = uptime_seconds(m.group(2))
    if m := re.search(r"Serial Number:\s*(\S+)", t):
        out["serial"] = m.group(1)
    if m := re.search(r"Hardware:\s*([^,\n]+)", t):
        out["hardware"] = m.group(1).strip()
    if m := re.search(r"-{3,}\[\s*(\S+)\s*\]-{3,}", t):
        out.setdefault("hostname", m.group(1))
    return out


def show_failover(text: str) -> dict[str, Any] | None:
    """``show failover``: {enabled, this_role, this_state, other_role, other_state, healthy}. None when it says nothing."""
    t = text or ""
    if re.search(r"^\s*Failover Off", t, re.MULTILINE | re.IGNORECASE):
        return {"enabled": False, "healthy": True}
    if not re.search(r"Failover On", t, re.IGNORECASE):
        return None
    out: dict[str, Any] = {"enabled": True}
    for who, key in (("This host", "this"), ("Other host", "other")):
        m = re.search(rf"^\s*{who}\s*:\s*(\w+)\s*-\s*(.+?)\s*$", t, re.MULTILINE)
        if m:
            out[f"{key}_role"], out[f"{key}_state"] = m.group(1), m.group(2)
    if m := re.search(r"Failover LAN Interface:\s*(\S+)", t):
        out["link"] = m.group(1)
    ok = {"active", "standby ready"}
    out["healthy"] = all(str(out.get(f"{k}_state", "")).lower() in ok for k in ("this", "other"))
    return out


# ------------------------------------------------------------------ VPN
def _blocks(text: str, start: str) -> list[dict[str, str]]:
    blocks: list[dict[str, str]] = []
    for line in (text or "").splitlines():
        kv = pairs(line)
        if not kv:
            continue
        if start in kv:
            blocks.append({})
        if blocks:
            for k, v in kv.items():
                blocks[-1].setdefault(k, v)
    return blocks


def vpn_l2l(text: str) -> list[dict[str, Any]]:
    """``show vpn-sessiondb l2l``: one row per connected site-to-site peer."""
    return [{"kind": "IPsec", "name": b.get("connection"), "remote": b.get("ip addr") or b.get("connection"), "up": True,
             "state": "up", "protocol": b.get("protocol"), "encryption": b.get("encryption"),
             "out_bytes": _num(b.get("bytes tx")), "in_bytes": _num(b.get("bytes rx")),
             "since": b.get("login time"), "uptime": b.get("duration")}
            for b in _blocks(text, "connection") if b.get("connection")]


def vpn_users(text: str, limit: int = 500) -> list[dict[str, Any]]:
    """``show vpn-sessiondb anyconnect``: connected remote-access users."""
    return [{"user": b.get("username"), "tunnel_ip": b.get("assigned ip"), "remote": b.get("public ip"),
             "protocol": b.get("protocol"), "since": b.get("login time"), "duration": b.get("duration"),
             "group": b.get("group policy") or b.get("tunnel group"),
             "bytes_out": _num(b.get("bytes tx")), "bytes_in": _num(b.get("bytes rx"))}
            for b in _blocks(text, "username")[:limit] if b.get("username")]


# ------------------------------------------------------------------ neighbours and routes
def show_arp(text: str) -> list[dict[str, Any]]:
    """``show arp``: [{nameif, ip, mac}] (the age column, or 'alias' for its own proxy entries, is ignored)."""
    out = []
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) >= 3 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", p[1]) and (mac := mac_colons(p[2])):
            if len(p) > 3 and p[3].lower() == "alias":
                continue
            out.append({"nameif": p[0], "ip": p[1], "mac": mac})
    return out


def default_routes(text: str) -> list[dict[str, Any]]:
    """Default routes in ``show route``: [{gateway, nameif, protocol}] (ECMP continuation lines included)."""
    out, in_default, proto = [], False, None
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([A-Z][A-Z0-9 ]{0,4}?)\*?\s+0\.0\.0\.0 0\.0\.0\.0\s+\[\d+/\d+\]\s+via\s+([\d.]+),\s*(\S+)", line)
        if m:
            in_default, proto = True, m.group(1).strip()
            out.append({"gateway": m.group(2), "nameif": m.group(3), "protocol": proto})
            continue
        c = re.match(r"^\s+\[\d+/\d+\]\s+via\s+([\d.]+),\s*(\S+)", line)
        if c and in_default:
            out.append({"gateway": c.group(1), "nameif": c.group(2), "protocol": proto})
            continue
        in_default = False
    return out
