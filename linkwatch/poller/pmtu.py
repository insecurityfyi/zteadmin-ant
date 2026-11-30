"""Path MTU and outgoing interface for a path probe target: the clues the server uses to spot tunnels on a path.

A tunnel (IPsec, GRE, WireGuard, a TLS VPN) wraps every packet in extra headers, so the largest packet that fits
through it is smaller than the 1500 bytes of plain Ethernet. This works like ``tracepath``: it sends UDP datagrams
with Don't Fragment set to the target's traceroute port and reads the ICMP "fragmentation needed" errors from the
socket's error queue. Each error names the router that sent it and the MTU it can carry, so the server can tell
where on the path the packet had to shrink. It needs no raw socket and no extra capability.

When nothing answers (no "fragmentation needed" and no "port unreachable" from the target), the result is marked
unconfirmed: the packet may have passed, or a firewall may be dropping the errors.
"""
from __future__ import annotations

import errno
import ipaddress
import os
import socket
import struct
import time
from pathlib import Path
from typing import Any

PORT = 33434
# Linux socket options (not all are exported by the socket module)
IP_MTU_DISCOVER, IP_PMTUDISC_PROBE, IP_RECVERR, IP_MTU = 10, 3, 11, 14
IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE, IPV6_RECVERR, IPV6_MTU = 23, 3, 25, 24
MSG_ERRQUEUE = 0x2000
SO_EE_ORIGIN_ICMP, SO_EE_ORIGIN_ICMP6 = 2, 3
_EE = struct.Struct("=IBBBBII")          # struct sock_extended_err

TUNNEL_TYPES = {768: "ipip", 769: "ip6ip6", 776: "sit", 778: "gre", 823: "ip6gre", 65534: "none"}


def _offender(data: bytes, v6: bool) -> str | None:
    """The address after sock_extended_err: the router (or host) that sent the ICMP error."""
    raw = data[_EE.size:]
    try:
        if not v6 and len(raw) >= 8 and struct.unpack_from("=H", raw)[0] == socket.AF_INET:
            return socket.inet_ntop(socket.AF_INET, raw[4:8])
        if v6 and len(raw) >= 24 and struct.unpack_from("=H", raw)[0] == socket.AF_INET6:
            return socket.inet_ntop(socket.AF_INET6, raw[8:24])
    except (OSError, ValueError, struct.error):
        pass
    return None


def _read_error(s: socket.socket, v6: bool, wait: float) -> dict | None:
    """Wait up to ``wait`` seconds for one ICMP error on the socket: {kind, mtu, at}, or None if nothing came."""
    end = time.monotonic() + wait
    while True:
        try:
            _data, anc, _flags, _addr = s.recvmsg(512, 512, MSG_ERRQUEUE | socket.MSG_DONTWAIT)
        except BlockingIOError:
            if time.monotonic() >= end:
                return None
            time.sleep(0.02)
            continue
        except OSError:
            return None
        for _level, _type, data in anc:
            if len(data) < _EE.size:
                continue
            ee_errno, origin, icmp_type, code, _pad, info, _d = _EE.unpack_from(data)
            at = _offender(data, v6)
            if origin not in (SO_EE_ORIGIN_ICMP, SO_EE_ORIGIN_ICMP6):
                if ee_errno == errno.EMSGSIZE:            # local: the outgoing interface is smaller
                    return {"kind": "local", "mtu": info or None, "at": None}
                continue
            if (not v6 and icmp_type == 3 and code == 4) or (v6 and icmp_type == 2):
                return {"kind": "frag", "mtu": info or None, "at": at}
            if (not v6 and icmp_type == 3 and code == 3) or (v6 and icmp_type == 1 and code == 4):
                return {"kind": "reached", "mtu": None, "at": at}
            return {"kind": "other", "mtu": None, "at": at}
        return {"kind": "other", "mtu": None, "at": None}


def measure(ip: str, if_mtu: int | None = None, timeout: float = 8.0, wait: float = 0.8) -> dict[str, Any]:
    """Path MTU to an address: {pmtu, if_mtu, at, confirmed, steps}. Blocking: run it in a thread.

    ``if_mtu`` is the outgoing interface's MTU (from :func:`route`); without it the socket's idea is used, which
    already includes any path MTU the kernel learned earlier."""
    addr = ipaddress.ip_address(ip)
    v6 = addr.version == 6
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if v6:
            s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE)
            s.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVERR, 1)
            level, opt, overhead = socket.IPPROTO_IPV6, IPV6_MTU, 48
        else:
            s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
            s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
            level, opt, overhead = socket.IPPROTO_IP, IP_MTU, 28
        s.connect((ip, PORT))
        if_mtu = if_mtu or s.getsockopt(level, opt)
        small = min(1280 if v6 else 576, if_mtu)
        mtu, at, steps = if_mtu, None, []
        good: int | None = None             # largest size the target answered
        bad: int | None = None              # smallest size known not to get through
        tried_small = False
        end = time.monotonic() + timeout
        while time.monotonic() < end and len(steps) < 14 and mtu > overhead:
            try:
                s.send(b"\0" * (mtu - overhead))
            except OSError as exc:
                if exc.errno != errno.EMSGSIZE:
                    break
                bad, mtu = mtu, max(overhead + 1, min(mtu - 1, s.getsockopt(level, opt)))
                continue
            got = _read_error(s, v6, wait)
            steps.append({"size": mtu, "got": got["kind"] if got else None, "at": got["at"] if got else None})
            kind = got["kind"] if got else None
            if kind in ("frag", "local") and got["mtu"] and got["mtu"] < mtu:
                bad, mtu = got["mtu"] + 1, got["mtu"]       # the error names the exact size that fits
                if kind == "frag":
                    at = got["at"]
                continue
            if kind == "reached":
                good = mtu
            elif kind is None and good is None and not tried_small:
                # silence: if a small packet gets an answer, something drops large packets without saying so
                # (a black hole), so search for the size; if not, the target just doesn't answer UDP
                tried_small = True
                if mtu > small and _answers(s, v6, overhead, small, wait):
                    good, bad = small, mtu
                else:
                    break
            elif kind is None:
                bad = mtu
            else:
                break
            if bad is None or good is None or bad - good <= 1:
                break
            mtu = (good + bad) // 2
        pmtu = good if good is not None else mtu
        return {"pmtu": pmtu, "if_mtu": if_mtu, "at": at, "confirmed": good is not None or at is not None,
                "silent_drop": at is None and good is not None and pmtu < if_mtu and any(x["got"] is None for x in steps),
                "steps": steps}
    finally:
        s.close()


def _answers(s: socket.socket, v6: bool, overhead: int, size: int, wait: float) -> bool:
    try:
        s.send(b"\0" * (size - overhead))
    except OSError:
        return False
    got = _read_error(s, v6, wait)
    return bool(got and got["kind"] == "reached")


# ------------------------------------------------------------------ outgoing interface
def _route_v4(ip: str, table: str = "/proc/net/route") -> str | None:
    want = int(ipaddress.IPv4Address(ip))
    best, best_len = None, -1
    try:
        lines = Path(table).read_text().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        f = line.split()
        if len(f) < 8 or not int(f[3], 16) & 1:          # RTF_UP
            continue
        dest = int.from_bytes(bytes.fromhex(f[1]), "little")
        mask = int.from_bytes(bytes.fromhex(f[7]), "little")
        if want & mask == dest and bin(mask).count("1") > best_len:
            best, best_len = f[0], bin(mask).count("1")
    return best


def _route_v6(ip: str, table: str = "/proc/net/ipv6_route") -> str | None:
    want = int(ipaddress.IPv6Address(ip))
    best, best_len = None, -1
    try:
        lines = Path(table).read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        f = line.split()
        if len(f) < 10 or f[9] == "lo":
            continue
        plen = int(f[1], 16)
        net = int(f[0], 16)
        mask = ((1 << 128) - 1) ^ ((1 << (128 - plen)) - 1) if plen else 0
        if want & mask == net & mask and plen > best_len:
            best, best_len = f[9], plen
    return best


def route(ip: str, sys_net: str = "/sys/class/net") -> dict[str, Any] | None:
    """The interface the poller host sends traffic to ``ip`` out of: {dev, mtu, type}. Needs host networking to be useful."""
    try:
        dev = _route_v6(ip) if ipaddress.ip_address(ip).version == 6 else _route_v4(ip)
    except ValueError:
        return None
    if not dev or "/" in dev or dev.startswith("."):
        return None
    base = os.path.join(sys_net, dev)

    def read(name: str) -> str | None:
        try:
            return Path(base, name).read_text().strip()
        except OSError:
            return None
    mtu, typ = read("mtu"), read("type")
    kind = "wireguard" if Path(base, "wireguard").exists() or (read("uevent") or "").find("DEVTYPE=wireguard") >= 0 else None
    return {"dev": dev[:32], "mtu": int(mtu) if mtu and mtu.isdigit() else None,
            "type": kind or (TUNNEL_TYPES.get(int(typ)) if typ and typ.isdigit() else None) or ("ether" if typ == "1" else typ)}


async def check(target: str) -> dict[str, Any]:
    """Path MTU and outgoing interface for a probe target (a name or an address), for the result item."""
    import asyncio
    loop = asyncio.get_running_loop()
    try:
        ip = str(ipaddress.ip_address(target))
    except ValueError:
        try:
            infos = await asyncio.wait_for(loop.getaddrinfo(target, None, type=socket.SOCK_DGRAM), timeout=5)
        except (OSError, asyncio.TimeoutError) as exc:
            return {"error": f"could not resolve {target}: {exc.__class__.__name__}"}
        if not infos:
            return {"error": f"could not resolve {target}"}
        ip = infos[0][4][0]
    out: dict[str, Any] = {"ip": ip, "route": route(ip)}
    try:
        out.update(await asyncio.wait_for(asyncio.to_thread(measure, ip, (out["route"] or {}).get("mtu")), timeout=15))
    except (OSError, ValueError, asyncio.TimeoutError) as exc:
        out["error"] = f"{exc.__class__.__name__}: {exc}"[:200]
    out.pop("steps", None)
    return out
