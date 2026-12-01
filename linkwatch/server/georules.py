"""Anycast addresses and per-address location overrides for the geographic path map.

Geo-IP databases place an address where its block is registered. For anycast services that is wrong: 1.1.1.1 is
answered by the Cloudflare site nearest the poller, but its /24 is registered to APNIC in Brisbane, so a path from
Chicago would be drawn to Australia. Known anycast ranges (and anything an admin marks as anycast) are therefore not
geolocated: the path map draws them at the last hop it could place, which is where the traffic actually entered the
service, and labels them as anycast in the hop details.

Admins can also pin an address or range to a place (``203.0.113.7 = 39.04, -77.49, Ashburn, US``), mark extra ranges
as anycast (``198.51.100.0/24 = anycast``), or switch the built-in anycast treatment off for a range
(``1.1.1.0/24 = geoip``). The most specific rule wins; admin rules win over the built-in list at the same length.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from sqlalchemy.orm import Session

from .db import get_setting, set_setting

SETTING = "geoip_rules"

# Ranges that are announced from many sites at once. Kept to services that are anycast as a whole (or to the specific
# anycast addresses of a service), so a unicast server is never pulled off its real location.
BUILTIN: list[tuple[str, str]] = [
    # Cloudflare: the whole public address space is anycast (DNS 1.1.1.1/1.0.0.1, CDN, WARP, Zero Trust).
    *[(n, "Cloudflare") for n in (
        "1.1.1.0/24", "1.0.0.0/24", "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
        "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32")],
    # Google Public DNS.
    *[(n, "Google Public DNS") for n in ("8.8.8.0/24", "8.8.4.0/24", "2001:4860:4860::/48")],
    # Quad9.
    *[(n, "Quad9") for n in ("9.9.9.0/24", "149.112.112.0/24", "2620:fe::/48")],
    # Cisco Umbrella / OpenDNS resolvers.
    *[(n, "Cisco Umbrella (OpenDNS)") for n in ("208.67.216.0/21", "2620:119:35::/48", "2620:119:53::/48")],
    # AdGuard DNS, Level 3 / Lumen resolvers, Hurricane Electric, Comodo, CleanBrowsing.
    *[(n, "AdGuard DNS") for n in ("94.140.14.0/24", "94.140.15.0/24", "2a10:50c0::/32")],
    *[(n, "Lumen DNS (4.2.2.x)") for n in ("4.2.2.0/24",)],
    *[(n, "Hurricane Electric DNS") for n in ("74.82.42.42/32", "2001:470:20::2/128")],
    *[(n, "CleanBrowsing DNS") for n in ("185.228.168.0/24", "185.228.169.0/24")],
    # Zscaler global ZIA Public Service Edges (the anycast "global ZEN" addresses; regular ZIA edges are unicast).
    *[(n, "Zscaler (global ZEN)") for n in ("185.46.212.88/31", "185.46.212.92/31", "185.46.212.97/32", "185.46.212.98/32")],
]
# Origin ASes that announce only anycast space. Used when an address isn't in a listed range but its AS is known.
BUILTIN_ASN = {13335: "Cloudflare", 209242: "Cloudflare", 19281: "Quad9", 36692: "Cisco Umbrella (OpenDNS)"}

_NETS = [(ipaddress.ip_network(n), label) for n, label in BUILTIN]
_LINE = re.compile(r"^([0-9a-fA-F:.]+(?:/\d{1,3})?)\s*(?:=|\t)\s*(.+)$")


# ------------------------------------------------------------------ admin rules
def parse(text: str) -> tuple[list[dict], list[str]]:
    """One rule per line: ``IP or CIDR = lat, lon[, city[, country]]``, ``= anycast[ name]`` or ``= geoip``.
    Returns (rules, lines that couldn't be read)."""
    rules, bad = [], []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = _LINE.match(line)
        try:
            net = ipaddress.ip_network(m.group(1), strict=False) if m else None
        except ValueError:
            net = None
        if net is None:
            bad.append(raw.strip())
            continue
        rhs = m.group(2).strip()
        word = rhs.split(None, 1)
        if word[0].lower() == "anycast":
            rules.append({"cidr": str(net), "kind": "anycast", "name": (word[1].strip() if len(word) > 1 else "")[:60]})
            continue
        if rhs.lower() in ("geoip", "geo-ip", "normal"):
            rules.append({"cidr": str(net), "kind": "geoip"})
            continue
        parts = [p.strip() for p in rhs.split(",")]
        try:
            lat, lon = float(parts[0]), float(parts[1])
        except (ValueError, IndexError):
            bad.append(raw.strip())
            continue
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            bad.append(raw.strip())
            continue
        country = (parts[3] if len(parts) > 3 else "").upper()[:2] or None
        rules.append({"cidr": str(net), "kind": "place", "lat": round(lat, 4), "lon": round(lon, 4),
                      "city": (parts[2] if len(parts) > 2 else "")[:120] or None, "country": country})
    return rules, bad


def text(rules: list[dict]) -> str:
    out = []
    for r in rules:
        if r["kind"] == "anycast":
            out.append(f"{r['cidr']} = anycast{' ' + r['name'] if r.get('name') else ''}")
        elif r["kind"] == "geoip":
            out.append(f"{r['cidr']} = geoip")
        else:
            tail = ", ".join(x for x in (r.get("city"), r.get("country")) if x)
            out.append(f"{r['cidr']} = {r['lat']}, {r['lon']}{', ' + tail if tail else ''}")
    return "\n".join(out)


def load(s: Session) -> list[dict]:
    try:
        v = json.loads(get_setting(s, SETTING, "") or "[]")
    except (TypeError, ValueError):
        return []
    return [r for r in v if isinstance(r, dict) and r.get("cidr") and r.get("kind") in ("place", "anycast", "geoip")] if isinstance(v, list) else []


def save(s: Session, rules: list[dict]) -> None:
    set_setting(s, SETTING, json.dumps(rules))


# ------------------------------------------------------------------ matching
def classify(ip: str | None, rules: list[dict], asn: int | None = None) -> dict[str, Any] | None:
    """What to do with an address instead of a plain geo-IP lookup, or None to look it up as usual:
    ``{"kind": "place", "place": {...}}`` for an admin override, ``{"kind": "anycast", "name": ...}`` for anycast."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return None
    best, plen = None, -1
    for r in rules:                                  # admin rules first, so they win ties
        try:
            net = ipaddress.ip_network(r["cidr"], strict=False)
        except ValueError:
            continue
        if net.version == addr.version and addr in net and net.prefixlen > plen:
            best, plen = r, net.prefixlen
    for net, label in _NETS:
        if net.version == addr.version and addr in net and net.prefixlen > plen:
            best, plen = {"kind": "anycast", "name": label}, net.prefixlen
    if best is None and asn in BUILTIN_ASN:
        best = {"kind": "anycast", "name": BUILTIN_ASN[asn]}
    if best is None or best["kind"] == "geoip":
        return None
    if best["kind"] == "anycast":
        return {"kind": "anycast", "name": best.get("name") or "anycast range"}
    return {"kind": "place", "place": {"city": best.get("city"), "region": None, "country": best.get("country"),
                                       "lat": best["lat"], "lon": best["lon"]}}
