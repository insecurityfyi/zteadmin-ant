"""Overlays on a path: where a path probe's traffic is inside a tunnel (IPsec, GRE, WireGuard, a TLS VPN, an SSE).

A traceroute can't see into a tunnel: the whole tunnel shows up as one hop, and the ISP hops it rides over are
hidden. So tunnels are found from the clues they leave, each with a confidence:

* **confirmed**: a hop answers from an address on a tunnel interface of a device we poll (pfSense ``ipsec1``,
  VyOS ``vti0``/``tun0``/``wg0``, Cisco ``Tunnel1`` (an FTD VTI is reported as IPsec), an OpenVPN ``ovpnc1``...), or inside a ZIA GRE tunnel's
  internal range, or the poller host itself routes the target out of a tunnel interface.
* **likely**: the path MTU is cut by an amount that matches a known encapsulation (GRE 24 bytes, IPsec about 52-73,
  WireGuard 60/80...), or the path goes from a private hop straight into an SSE provider's network (Zscaler,
  Netskope, Cato...) with no ISP hops in between.
* **possible**: weaker patterns, such as two private hops many milliseconds apart (a site-to-site tunnel or a
  private WAN), or an MTU cut that matches nothing exactly.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from .models import AsnInfo, Device, Integration
from .paths import network_of, special

KINDS = {"ipsec": "IPsec", "gre": "GRE", "wireguard": "WireGuard", "tls": "TLS VPN", "ipip": "IP-in-IP", "vxlan": "VXLAN",
         "pppoe": "PPPoE", "sse": "SSE tunnel", "vpn": "Site-to-site VPN", "tunnel": "Tunnel", "mpls": "MPLS"}
RANK = {"confirmed": 3, "likely": 2, "possible": 1}

_IFKINDS = [(re.compile(p, re.IGNORECASE), k) for p, k in (
    (r"^(ipsec\d|vti\d|xfrm|st\d|tunnel\.\d|enc\d)", "ipsec"),       # pfSense, VyOS/Linux, Juniper, PAN-OS
    (r"^(tun_wg|wg\d|wireguard|tailscale)", "wireguard"),
    (r"^(ovpn[cs]?\d|openvpn|vtun\d|ssl\.|sslvpn|zcctun|cloudflarewarp)", "tls"),
    (r"^(gre\d|gretap|ip6gre|tun\d+$)", "gre"),                         # VyOS tunX is GRE unless set otherwise
    (r"^(gif\d|ipip|sit\d)", "ipip"),
    (r"^tunnel\s*\d", "tunnel"),                                        # Cisco IOS Tunnel1: GRE or an IPsec VTI
    (r"^ppp", "pppoe"),
)]
_DEV_TYPES = {"gre": "gre", "ip6gre": "gre", "ipip": "ipip", "sit": "ipip", "ip6ip6": "ipip", "wireguard": "wireguard"}

# SSE / SASE providers whose edges carry tunnelled traffic, matched on the RIPE holder name
SSE = [(re.compile(p, re.IGNORECASE), name, how) for p, name, how in (
    (r"zscaler", "Zscaler", "GRE or IPsec from the firewall, or Client Connector's Z-Tunnel (TLS/DTLS)"),
    (r"netskope", "Netskope", "IPsec or GRE from the firewall, or the Netskope client's TLS tunnel"),
    (r"cato", "Cato Networks", "Cato Socket or client (DTLS), or IPsec from a firewall"),
    (r"iboss", "iboss", "IPsec or GRE from the firewall, or the iboss client tunnel"),
    (r"forcepoint", "Forcepoint", "IPsec or GRE from the firewall, or the Forcepoint client tunnel"),
    (r"palo ?alto|pan0001", "Palo Alto Prisma Access", "IPsec from the firewall, or GlobalProtect (TLS/IPsec)"),
    (r"cloudflare", "Cloudflare", "WARP (WireGuard or MASQUE over QUIC), or Magic WAN (IPsec or GRE)"),
)]


def iface_kind(name: Any) -> str | None:
    n = str(name or "").strip()
    return next((k for rx, k in _IFKINDS if rx.search(n)), None)


# ------------------------------------------------------------------ what we know about tunnel interfaces
def _net(text: Any, default_prefix: int = 29) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    t = str(text or "").strip()
    if not t:
        return None
    try:
        if "-" in t:                                         # "172.17.6.240-172.17.6.247"
            a, b = (ipaddress.ip_address(x.strip()) for x in t.split("-", 1))
            lo, hi = min(a, b), max(a, b)
            return next(ipaddress.summarize_address_range(lo, hi))
        return ipaddress.ip_network(t if "/" in t else f"{t}/{default_prefix}", strict=False)
    except (ValueError, TypeError, StopIteration):
        return None


def tunnel_index(s: Session) -> list[dict[str, Any]]:
    """Tunnel subnets we know of: [{net, kind, device, ifname, note}] from polled devices and the Zscaler integration."""
    from .layers import _rows
    integs = {i.id: i for i in s.scalars(select(Integration).where(Integration.enabled.is_(True)))}
    out: list[dict[str, Any]] = []
    for d in s.scalars(select(Device).options(selectinload(Device.ports)).where(Device.disabled.is_(False))):
        types = {}
        integ = integs.get(d.integration_id or 0)
        if integ is not None and integ.kind == "vyos":
            types = {str(r.get("name")): r.get("type") for r in (integ.data or {}).get("interfaces") or [] if isinstance(r, dict)}
        for r in _rows(d, integs):
            kind = r.get("tunnel") or {"vti": "ipsec", "tunnel": "gre", "wireguard": "wireguard", "openvpn": "tls"}.get(types.get(r["ifname"]) or "") \
                or iface_kind(r["ifname"]) or iface_kind(r.get("label"))
            if kind and kind != "pppoe":
                out.append({"net": r["iface"].network, "kind": kind, "device": d.hostname, "ifname": r["ifname"],
                            "note": r.get("label")})
    for integ in integs.values():
        if integ.kind != "zscaler":
            continue
        for t in ((integ.data or {}).get("zia") or {}).get("tunnels") or []:
            net = _net(t.get("inside")) if isinstance(t, dict) else None
            if net is not None:
                out.append({"net": net, "kind": "gre", "device": f"ZIA GRE tunnel from {t.get('source_ip') or '?'}",
                            "ifname": None, "note": " / ".join(x for x in (t.get("primary"), t.get("secondary")) if x) or None,
                            "zscaler": True})
    return out


# ------------------------------------------------------------------ path MTU
def mtu_guess(pmtu: int, base: int = 1500) -> dict[str, Any] | None:
    """What a path MTU below 1500 suggests: {kind, tag, text, exact}, or None for a full-size path."""
    o = base - pmtu
    if o <= 0:
        return None
    exact = {
        4: ("mpls", "MPLS/VLAN", "one MPLS label or VLAN tag (4 bytes)"),
        8: ("pppoe", "PPPoE", "PPPoE on the internet line (8 bytes). That's the access line, not a tunnel over it"),
        20: ("ipip", "IP-in-IP", "IP-in-IP (20 bytes)"),
        24: ("gre", "GRE", "GRE (24 bytes of outer IP and GRE header)"),
        28: ("gre", "GRE", "GRE with a key or sequence number (28 bytes), or IP-in-IP over PPPoE"),
        32: ("gre", "GRE", "GRE over a PPPoE line (24 + 8 bytes)"),
        50: ("vxlan", "VXLAN", "VXLAN (50 bytes)"),
        60: ("wireguard", "WireGuard", "WireGuard over IPv4 (60 bytes)"),
        80: ("wireguard", "WireGuard/IPsec", "WireGuard's default MTU of 1420. Also a common IPsec setting"),
        100: ("tunnel", "IPsec/GRE", "MTU 1400, the size Zscaler and most firewall vendors recommend for GRE and IPsec tunnels"),
        220: ("tls", "TLS/QUIC VPN", "MTU 1280, used by Cloudflare WARP (MASQUE) and several TLS/DTLS VPN clients"),
    }.get(o)
    if exact:
        return {"kind": exact[0], "tag": exact[1], "text": exact[2], "exact": True, "overhead": o}
    if 52 <= o <= 79:
        k, tag, text = "ipsec", "IPsec", f"IPsec ESP in tunnel mode, which adds about 52 to 73 bytes ({o} here)"
    elif 81 <= o <= 99:
        k, tag, text = "ipsec", "IPsec", f"IPsec with NAT traversal or over PPPoE ({o} bytes)"
    elif 101 <= o <= 160:
        k, tag = "tunnel", "Stacked tunnel"
        text = f"{o} bytes: tunnels stacked (GRE over IPsec, IPsec over PPPoE) or an SD-WAN/TLS overlay"
    elif o > 160:
        k, tag, text = "tls", "TLS/DTLS VPN", f"{o} bytes less than Ethernet: usually a TLS/DTLS VPN or several stacked tunnels"
    elif o in (12, 16):
        k, tag, text = "mpls", "MPLS/VLAN", f"{o // 4} MPLS labels or VLAN tags"
    else:
        k, tag, text = "tunnel", "Tunnel", f"{o} bytes of extra headers, which matches no common encapsulation exactly"
    return {"kind": k, "tag": tag, "text": text, "exact": False, "overhead": o}


# ------------------------------------------------------------------ detection
def _finding(kind: str, confidence: str, from_n: int | None, to_n: int | None, tag: str, evidence: str, source: str) -> dict:
    return {"kind": kind, "label": KINDS.get(kind, kind), "tag": tag, "confidence": confidence, "from_n": from_n, "to_n": to_n,
            "evidence": [evidence], "sources": [source]}


def _private(ip: str | None) -> bool:
    return special(ip) in ("Private network", "Carrier-grade NAT")


def detect(hops: list[dict], cache: dict[str, AsnInfo], mtu: dict | None = None, tunnels: list[dict] | None = None) -> dict[str, Any]:
    """Overlays seen on one path: {findings, mtu, summary}. ``from_n``/``to_n`` are hop numbers (0 = the poller)."""
    found: list[dict] = []
    resp = [h for h in hops if h.get("ip")]
    prev_of = {}
    last = None
    for h in resp:
        prev_of[h["n"]] = last
        last = h

    # 1. hops answering from a tunnel interface's subnet
    for h in resp:
        try:
            a = ipaddress.ip_address(h["ip"])
        except ValueError:
            continue
        hit = next((t for t in tunnels or [] if t["net"].version == a.version and a in t["net"]), None)
        if hit is None:
            continue
        p = prev_of.get(h["n"])
        where = f"{hit['device']}" + (f" interface {hit['ifname']}" if hit.get("ifname") else "")
        note = f" ({hit['note']})" if hit.get("note") else ""
        found.append(_finding(hit["kind"], "confirmed", p["n"] if p else 0, h["n"],
                              "Zscaler GRE" if hit.get("zscaler") else KINDS[hit["kind"]],
                              f"Hop {h['n']} ({h['ip']}) is in {hit['net']}, the subnet of {where}{note}.", "interface"))

    # 2. the poller host itself sends the traffic into a tunnel
    route = (mtu or {}).get("route") or {}
    if route.get("dev"):
        kind = _DEV_TYPES.get(route.get("type") or "") or iface_kind(route["dev"])
        if kind is None and route.get("type") == "none":
            kind = "tunnel"                                  # a TUN/point-to-point device without a known name
        if kind and kind != "pppoe":
            found.append(_finding(kind, "confirmed", 0, resp[0]["n"] if resp else None, KINDS[kind],
                                  f"The poller host sends this traffic out of {route['dev']} ({route.get('type') or 'unknown type'}"
                                  f"{', MTU ' + str(route['mtu']) if route.get('mtu') else ''}), a tunnel interface.", "poller"))

    # 3. straight from a private hop into an SSE provider's network
    first_public = next((h for h in resp if special(h["ip"]) is None), None)
    for i, h in enumerate(resp):
        holder = (cache.get(h["ip"]).holder if cache.get(h["ip"]) else None) or ""
        prov = next(((name, how) for rx, name, how in SSE if holder and rx.search(holder)), None)
        if prov is None:
            continue
        net = network_of(h["ip"], cache)
        beyond = [x for x in resp[i + 1:] if special(x["ip"]) is None and network_of(x["ip"], cache)["key"] not in (net["key"], "?")]
        if not beyond:
            break                     # the target is the provider's own service: reaching it isn't a tunnel
        p = prev_of.get(h["n"])
        if h is first_public and (p is None or _private(p["ip"])):
            jump = (h["avg"] - p["avg"]) if p and h.get("avg") is not None and p.get("avg") is not None else None
            step = f", +{jump:.0f} ms" if jump and jump > 0 else ""
            found.append(_finding("sse", "likely", p["n"] if p else 0, h["n"], f"{prov[0]} tunnel",
                                  f"The path goes from {'hop ' + str(p['n']) + ' (' + p['ip'] + ', private)' if p else 'the poller'} "
                                  f"straight into {prov[0]} at hop {h['n']} ({h['ip']}){step}, "
                                  f"with no ISP hops in between, so the ISP part is hidden inside a tunnel: {prov[1]}.", "sse"))
        else:
            found.append(_finding("sse", "possible", p["n"] if p else 0, h["n"], f"via {prov[0]}",
                                  f"Traffic passes through {prov[0]} at hop {h['n']} ({h['ip']}) before reaching other networks, "
                                  f"so it is being steered through {prov[0]}: {prov[1]}.", "sse"))
        break

    # 4. two private hops far apart, before any public hop: a site-to-site tunnel or private WAN
    for p, h in zip(resp, resp[1:]):
        if first_public is not None and resp.index(h) >= resp.index(first_public):
            break
        if special(p["ip"]) == "Private network" and special(h["ip"]) == "Private network" \
                and p.get("best") is not None and h.get("best") is not None and h.get("avg") is not None and p.get("avg") is not None:
            jump = h["avg"] - p["avg"]
            if jump >= 8 and h["best"] - p["best"] >= 5:
                found.append(_finding("vpn", "possible", p["n"], h["n"], "Site-to-site VPN?",
                                      f"Hop {p['n']} ({p['ip']}) to hop {h['n']} ({h['ip']}) adds {jump:.0f} ms, yet both are private "
                                      f"addresses with no ISP hops between them: the WAN part is hidden inside a site-to-site tunnel "
                                      f"(IPsec or GRE) or a private WAN such as MPLS.", "latency"))

    # 5. the path MTU
    info = dict(mtu or {})
    pmtu = info.get("pmtu") if info.get("confirmed") else None
    guess = mtu_guess(pmtu) if pmtu else None
    info["guess"] = guess
    if guess:
        at = info.get("at")
        hop_at = next((h for h in resp if h["ip"] == at), None) if at else None
        nxt = next((h for h in resp if hop_at and h["n"] > hop_at["n"]), None)
        local = not at and info.get("if_mtu") and info["if_mtu"] == pmtu and route.get("dev")
        if local:
            from_n, to_n = 0, resp[0]["n"] if resp else None
            ev = f"The poller's own interface {route['dev']} has an MTU of {pmtu}: {guess['text']}."
        else:
            from_n, to_n = (hop_at["n"], nxt["n"] if nxt else None) if hop_at else (None, None)
            who = f"hop {hop_at['n']} ({at})" if hop_at else (f"{at}, which isn't on the trace" if at else None)
            ev = (f"Path MTU is {pmtu} bytes" + (f", reported by {who}" if who else "") + f": {guess['text']}."
                  + (" Larger packets were dropped without a 'fragmentation needed' reply." if info.get("silent_drop") else ""))
        conf = "likely" if guess["exact"] and guess["kind"] not in ("pppoe", "mpls") else "possible"
        f = _finding(guess["kind"], conf, from_n, to_n, guess["tag"], ev, "mtu")
        f["informational"] = guess["kind"] in ("pppoe", "mpls")
        found.append(f)

    return {"findings": _merge(found), "mtu": info, "summary": _summary(found, info)}


def _merge(found: list[dict]) -> list[dict]:
    """One finding per segment: the strongest kind and confidence, with every clue as evidence."""
    order = {"interface": 0, "poller": 1, "sse": 2, "mtu": 3, "latency": 4}
    out: list[dict] = []
    floating = [f for f in found if f["from_n"] is None]
    placed = sorted((f for f in found if f["from_n"] is not None), key=lambda f: (order[f["sources"][0]], f["from_n"]))
    for f in placed:
        same = next((g for g in out if g["from_n"] == f["from_n"]
                     and (g["to_n"] == f["to_n"] or None in (g["to_n"], f["to_n"]))), None)
        if same is None:
            out.append(dict(f, evidence=list(f["evidence"]), sources=list(f["sources"])))
            continue
        same["evidence"] += f["evidence"]
        same["sources"] += f["sources"]
        same["to_n"] = same["to_n"] if same["to_n"] is not None else f["to_n"]
        if RANK[f["confidence"]] > RANK[same["confidence"]]:
            same["confidence"] = f["confidence"]
        specific = f["sources"][0] == "mtu" and f["kind"] in ("ipsec", "gre", "wireguard", "tls", "ipip", "vxlan", "tunnel")
        if same["sources"][0] == "latency" and specific:
            # two independent clues for the same segment; the MTU says what kind of tunnel it is
            same.update(kind=f["kind"], label=f["label"], tag=f["tag"], confidence="likely")
        elif same["kind"] == "sse" and specific:
            same["tag"] = f"{same['tag']} · {f['tag']}"
    for f in floating:                                       # an MTU cut we can't place: join a lone tunnel finding
        tunnels = [g for g in out if not g.get("informational")]
        if len(tunnels) == 1 and not f.get("informational"):
            tunnels[0]["evidence"] += f["evidence"]
            tunnels[0]["sources"] += f["sources"]
        else:
            out.append(f)
    for f in out:
        f["sources"] = list(dict.fromkeys(f["sources"]))
        if {"mtu", "latency"} <= set(f["sources"]) and RANK[f["confidence"]] < RANK["likely"]:
            f["confidence"] = "likely"                       # two independent clues for the same segment
    return sorted(out, key=lambda f: (f["from_n"] is None, f["from_n"] or 0))


def _summary(found: list[dict], mtu: dict) -> str:
    real = [f for f in found if not f.get("informational")]
    if real:
        return ""
    if mtu.get("pmtu") and mtu.get("confirmed") and mtu["pmtu"] >= 1500:
        return ("No overlay seen: full 1500-byte packets reach the target, and no hop is on a tunnel interface or an SSE "
                "edge. A tunnel that fragments packets or clears the Don't Fragment bit can still hide, so check the "
                "firewall if you expect one.")
    if mtu.get("error") or not mtu.get("pmtu"):
        return "No overlay seen on the hops. The path MTU wasn't measured, which is the best clue for IPsec and GRE."
    if not mtu.get("confirmed"):
        return ("No overlay seen on the hops. The path MTU couldn't be confirmed: the target doesn't answer UDP and no router "
                "reported a smaller MTU.")
    return "No overlay seen."
