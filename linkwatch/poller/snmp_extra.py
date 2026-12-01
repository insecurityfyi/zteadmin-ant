"""The rest of an SNMP poll: health sensors, hardware inventory, storage, system and disk I/O counters,
custom OIDs and LLDP/CDP neighbours.

Every function takes a session with ``walk(base) -> {index_suffix: value}`` and ``get(oids) -> {oid: value}`` and
never raises: a device that doesn't implement a MIB simply returns nothing for it.

MIBs: ENTITY-MIB and ENTITY-SENSOR-MIB (standard), CISCO-ENVMON-MIB, LM-SENSORS-MIB (net-snmp on Linux),
HOST-RESOURCES-MIB storage and processes, TCP-MIB, IP-MIB and UDP-MIB scalars, UCD-SNMP-MIB load, swap and diskIOTable,
LLDP-MIB and CISCO-CDP-MIB.

System and disk I/O readings are returned as sensor rows. Counters are sent raw (``"counter": True``); the server turns
two readings into a rate, so a poller never has to remember anything between polls.
"""
from __future__ import annotations

import ipaddress
import logging
from typing import Any

from ..common.mac import from_snmp, is_multicast, norm_mac

log = logging.getLogger("linkwatch.snmp")

ENT = "1.3.6.1.2.1.47.1.1.1.1"
ENT_COLS = {"descr": 2, "contained_in": 4, "class": 5, "name": 7, "hw": 8, "fw": 9, "sw": 10, "serial": 11, "mfg": 12, "model": 13}
ENT_CLASS = {1: "other", 2: "unknown", 3: "chassis", 4: "backplane", 5: "container", 6: "power supply", 7: "fan",
             8: "sensor", 9: "module", 10: "port", 11: "stack", 12: "cpu"}
SENSOR = "1.3.6.1.2.1.99.1.1.1"     # entPhySensorTable: .1 type .2 scale .3 precision .4 value .5 oper status
SENSOR_TYPE = {3: ("voltage", "V AC"), 4: ("voltage", "V"), 5: ("current", "A"), 6: ("power", "W"), 7: ("frequency", "Hz"),
               8: ("temperature", "°C"), 9: ("humidity", "%"), 10: ("fan", "rpm"), 11: ("airflow", "CMM"), 12: ("state", "")}
SCALE = {1: -24, 2: -21, 3: -18, 4: -15, 5: -12, 6: -9, 7: -6, 8: -3, 9: 0, 10: 3, 11: 6, 12: 9, 13: 12, 14: 15, 15: 18, 16: 21, 17: 24}
CISCO_TEMP = "1.3.6.1.4.1.9.9.13.1.3.1"   # .2 descr .3 value .4 threshold .6 state
CISCO_FAN = "1.3.6.1.4.1.9.9.13.1.4.1"    # .2 descr .3 state
CISCO_PSU = "1.3.6.1.4.1.9.9.13.1.5.1"    # .2 descr .3 state
CISCO_STATE = {1: "ok", 2: "warn", 3: "crit", 4: "crit", 5: None, 6: "crit"}
LM = "1.3.6.1.4.1.2021.13.16"             # .2 temperature (m°C), .3 fan (rpm), .4 voltage (mV); .1.2 device .1.3 value
HR_STORAGE = "1.3.6.1.2.1.25.2.3.1"       # .2 type .3 descr .4 units .5 size .6 used
HR_DISK_TYPES = {"1.3.6.1.2.1.25.2.1.4": "disk", "1.3.6.1.2.1.25.2.1.10": "network disk", "1.3.6.1.2.1.25.2.1.9": "flash"}
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"       # .5 chassis id .7 port id .8 port desc .9 sys name .10 sys desc
LLDP_LOC_PORT = "1.0.8802.1.1.2.1.3.7.1"  # .3 port id .4 port desc
LLDP_MAN = "1.0.8802.1.1.2.1.4.2.1.3"     # lldpRemManAddrIfSubtype, the address is in the index
CDP = "1.3.6.1.4.1.9.9.23.1.2.1.1"        # .4 address .6 device id .7 device port .8 platform
MAX_ROWS = 2000

# Scalars for the "System" readings: (key, OID, name, unit, counter?, scale)
SYSTEM = [
    ("sys.load1", "1.3.6.1.4.1.2021.10.1.5.1", "Load average (1 min)", "", False, 0.01),      # UCD laLoadInt, x100
    ("sys.load5", "1.3.6.1.4.1.2021.10.1.5.2", "Load average (5 min)", "", False, 0.01),
    ("sys.load15", "1.3.6.1.4.1.2021.10.1.5.3", "Load average (15 min)", "", False, 0.01),
    ("sys.procs", "1.3.6.1.2.1.25.1.6.0", "Processes", "", False, 1),                          # hrSystemProcesses
    ("sys.tcp_estab", "1.3.6.1.2.1.6.9.0", "TCP connections established", "", False, 1),       # tcpCurrEstab
    ("sys.tcp_active", "1.3.6.1.2.1.6.5.0", "TCP connections opened", "/s", True, 1),           # tcpActiveOpens
    ("sys.tcp_passive", "1.3.6.1.2.1.6.6.0", "TCP connections accepted", "/s", True, 1),        # tcpPassiveOpens
    ("sys.tcp_fails", "1.3.6.1.2.1.6.7.0", "TCP failed connection attempts", "/s", True, 1),    # tcpAttemptFails
    ("sys.tcp_resets", "1.3.6.1.2.1.6.8.0", "TCP connection resets", "/s", True, 1),            # tcpEstabResets
    ("sys.tcp_out", "1.3.6.1.2.1.6.11.0", "TCP segments sent", "/s", True, 1),                  # tcpOutSegs
    ("sys.tcp_retrans", "1.3.6.1.2.1.6.12.0", "TCP retransmits", "/s", True, 1),                # tcpRetransSegs
    ("sys.ip_in", "1.3.6.1.2.1.4.3.0", "IP packets received", "/s", True, 1),                   # ipInReceives
    ("sys.ip_in_hdr", "1.3.6.1.2.1.4.4.0", "IP header errors", "/s", True, 1),                  # ipInHdrErrors
    ("sys.ip_fwd", "1.3.6.1.2.1.4.6.0", "IP packets forwarded", "/s", True, 1),                 # ipForwDatagrams
    ("sys.ip_in_disc", "1.3.6.1.2.1.4.8.0", "IP input discards", "/s", True, 1),                # ipInDiscards
    ("sys.ip_out_disc", "1.3.6.1.2.1.4.11.0", "IP output discards", "/s", True, 1),             # ipOutDiscards
    ("sys.udp_in_err", "1.3.6.1.2.1.7.3.0", "UDP receive errors", "/s", True, 1),               # udpInErrors
    ("sys.udp_noport", "1.3.6.1.2.1.7.2.0", "UDP to closed ports", "/s", True, 1),              # udpNoPorts
]
UCD_SWAP_TOTAL, UCD_SWAP_AVAIL = "1.3.6.1.4.1.2021.4.3.0", "1.3.6.1.4.1.2021.4.4.0"
DISKIO = "1.3.6.1.4.1.2021.13.15.1.1"     # .2 device .3/.4 read/written bytes (32-bit) .12/.13 the same, 64-bit
DISKIO_SKIP = ("loop", "ram", "fd", "sr")
MAX_CUSTOM_ROWS = 1000


async def _walk(s, base: str) -> dict[str, Any]:
    try:
        return await s.walk(base, max_rows=MAX_ROWS)
    except TypeError:            # test doubles without max_rows
        return await s.walk(base)
    except Exception as exc:     # noqa: BLE001 - an unanswered MIB is normal
        log.debug("walk %s failed: %s", base, exc)
        return {}


async def _cols(s, base: str, cols: dict[str, int]) -> dict[str, dict[str, Any]]:
    """Walk several columns of one table and return {row_index: {name: value}}."""
    rows: dict[str, dict[str, Any]] = {}
    for name, col in cols.items():
        for idx, v in (await _walk(s, f"{base}.{col}")).items():
            rows.setdefault(idx, {})[name] = v
    return rows


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ inventory and sensors
async def entities(s) -> dict[str, dict[str, Any]]:
    return await _cols(s, ENT, ENT_COLS)


def inventory_from(ents: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Physical parts worth listing: chassis, stack members, modules, power supplies, fans, CPUs (not ports or sensors)."""
    out = []
    for idx, e in sorted(ents.items(), key=lambda kv: _int(kv[0]) or 0):
        cls = ENT_CLASS.get(_int(e.get("class")) or 0, "other")
        if cls in ("port", "sensor", "container", "backplane") and not e.get("serial"):
            continue
        if not any(e.get(k) for k in ("descr", "name", "serial", "model")):
            continue
        out.append({"index": _int(idx), "class": cls, "name": e.get("name") or e.get("descr"), "descr": e.get("descr"),
                    "model": e.get("model") or None, "serial": e.get("serial") or None, "hw": e.get("hw") or None,
                    "fw": e.get("fw") or None, "sw": e.get("sw") or None, "mfg": e.get("mfg") or None,
                    "parent": _int(e.get("contained_in"))})
    return out[:500]


async def sensors(s, ents: dict[str, dict[str, Any]], sys_object_id: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    rows = await _cols(s, SENSOR, {"type": 1, "scale": 2, "precision": 3, "value": 4, "status": 5})
    for idx, r in rows.items():
        kind, unit = SENSOR_TYPE.get(_int(r.get("type")) or 0, (None, ""))
        raw = _int(r.get("value"))
        if kind is None or raw is None:
            continue
        status = {1: "ok", 2: None, 3: "crit"}.get(_int(r.get("status")) or 0, None)
        if status is None and _int(r.get("status")) == 2:
            continue                                      # "unavailable": nothing plugged in there
        value = raw * (10 ** SCALE.get(_int(r.get("scale")) or 9, 0)) / (10 ** (_int(r.get("precision")) or 0))
        e = ents.get(idx) or {}
        out.append({"key": f"ent.{idx}", "kind": kind, "name": e.get("name") or e.get("descr") or f"Sensor {idx}",
                    "unit": unit, "value": round(value, 3), "status": status or "ok"})
    if sys_object_id.startswith("1.3.6.1.4.1.9."):
        temps = await _cols(s, CISCO_TEMP, {"descr": 2, "value": 3, "threshold": 4, "state": 6})
        for idx, r in temps.items():
            st = CISCO_STATE.get(_int(r.get("state")) or 0, "ok")
            if st is None or _int(r.get("value")) is None:
                continue
            out.append({"key": f"ciscotemp.{idx}", "kind": "temperature", "name": r.get("descr") or f"Temperature {idx}",
                        "unit": "°C", "value": float(r["value"]), "high": _int(r.get("threshold")), "status": st})
        for base, kind in ((CISCO_FAN, "fan state"), (CISCO_PSU, "power supply")):
            for idx, r in (await _cols(s, base, {"descr": 2, "state": 3})).items():
                st = CISCO_STATE.get(_int(r.get("state")) or 0, "ok")
                if st is None:
                    continue
                out.append({"key": f"cisco{'fan' if 'fan' in kind else 'psu'}.{idx}", "kind": "state", "name": r.get("descr") or kind,
                            "unit": "", "value": {"ok": 1, "warn": 2, "crit": 3}[st], "status": st, "label": kind})
    if not out:
        for col, kind, unit, div in ((2, "temperature", "°C", 1000), (3, "fan", "rpm", 1), (4, "voltage", "V", 1000)):
            for idx, r in (await _cols(s, f"{LM}.{col}.1", {"name": 2, "value": 3})).items():
                v = _int(r.get("value"))
                if v is None or (kind == "temperature" and not 0 < v < 150_000):
                    continue
                out.append({"key": f"lm{col}.{idx}", "kind": kind, "name": r.get("name") or f"{kind} {idx}", "unit": unit,
                            "value": round(v / div, 2), "status": "ok"})
    return out[:300]


async def storage(s) -> list[dict[str, Any]]:
    out = []
    rows = await _cols(s, HR_STORAGE, {"type": 2, "descr": 3, "units": 4, "size": 5, "used": 6})
    for idx, r in rows.items():
        kind = HR_DISK_TYPES.get(str(r.get("type") or ""))
        units, size, used = _int(r.get("units")) or 0, _int(r.get("size")) or 0, _int(r.get("used"))
        if kind is None or size <= 0 or used is None:
            continue
        out.append({"key": f"hr.{idx}", "name": r.get("descr") or f"Storage {idx}", "kind": kind,
                    "size": size * units, "used": used * units, "pct": round(100.0 * used / size, 1)})
    return out[:100]


# ------------------------------------------------------------------ neighbours
def _mac(v) -> str | None:
    if not v:
        return None
    t = str(v).lower()
    parts = t.replace("-", ":").split(":")
    if len(parts) == 6 and all(len(p) == 2 for p in parts):
        return ":".join(parts)
    return t


def _ip_from_octets(v) -> str | None:
    if not v:
        return None
    t = str(v)
    try:
        if ":" in t:                                     # "0a:00:00:01" from a non-printable OctetString
            octets = bytes(int(x, 16) for x in t.split(":"))
            if len(octets) in (4, 16):
                return str(ipaddress.ip_address(octets))
        return str(ipaddress.ip_address(t))
    except ValueError:
        return None


async def neighbours(s, ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_name = {}
    for p in ports:
        for k in ("name", "alias"):
            if p.get(k):
                by_name.setdefault(str(p[k]).lower(), p["ifindex"])
    out: list[dict[str, Any]] = []

    rem = await _cols(s, LLDP_REM, {"chassis": 5, "port_id": 7, "port_desc": 8, "sys_name": 9, "sys_desc": 10})
    if rem:
        loc = await _cols(s, LLDP_LOC_PORT, {"port_id": 3, "port_desc": 4})
        addrs: dict[tuple[str, str], str] = {}
        for idx in await _walk(s, LLDP_MAN):
            parts = idx.split(".")       # timeMark.localPort.remIndex.addrSubtype.len.octets...
            if len(parts) >= 9 and parts[3] == "1" and parts[4] == "4":
                addrs.setdefault((parts[1], parts[2]), ".".join(parts[5:9]))
        for idx, r in rem.items():
            parts = idx.split(".")
            if len(parts) < 3:
                continue
            lport, rindex = parts[1], parts[2]
            lp = loc.get(lport) or {}
            local_name = lp.get("port_desc") or lp.get("port_id") or lport
            ifindex = by_name.get(str(lp.get("port_id") or "").lower()) or by_name.get(str(lp.get("port_desc") or "").lower())
            if ifindex is None and lport.isdigit() and any(p["ifindex"] == int(lport) for p in ports):
                ifindex = int(lport)
            out.append({"protocol": "lldp", "local_port": str(local_name), "ifindex": ifindex,
                        "remote_name": r.get("sys_name") or None, "remote_port": r.get("port_desc") or r.get("port_id") or None,
                        "remote_chassis": _mac(r.get("chassis")), "remote_ip": addrs.get((lport, rindex)),
                        "remote_platform": (str(r.get("sys_desc") or "").splitlines() or [None])[0]})

    cdp = await _cols(s, CDP, {"address": 4, "device_id": 6, "device_port": 7, "platform": 8})
    seen = {(n["ifindex"], (n["remote_name"] or "").lower().split(".")[0]) for n in out}
    for idx, r in cdp.items():
        ifx = _int(idx.split(".")[0])
        name = r.get("device_id") or None
        if (ifx, (name or "").lower().split(".")[0]) in seen:
            continue                                     # same neighbour already seen over LLDP
        port = next((p for p in ports if p["ifindex"] == ifx), None)
        out.append({"protocol": "cdp", "local_port": (port or {}).get("name") or str(ifx), "ifindex": ifx,
                    "remote_name": name, "remote_port": r.get("device_port") or None, "remote_chassis": None,
                    "remote_ip": _ip_from_octets(r.get("address")), "remote_platform": r.get("platform") or None})
    return out[:500]


# ------------------------------------------------------------------ VLANs and IP addresses (for the Layer 2 and 3 maps)
IP_ADDR = "1.3.6.1.2.1.4.20.1"            # ipAddrTable, index = the address: .2 ifIndex .3 netmask
BRIDGE_PORT = "1.3.6.1.2.1.17.1.4.1.2"    # dot1dBasePortIfIndex: bridge port -> ifIndex
QB_STATIC = "1.3.6.1.2.1.17.7.1.4.3.1"    # dot1qVlanStaticTable, index = VLAN: .1 name .2 egress ports .4 untagged ports
QB_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"    # dot1qPvid: bridge port -> its untagged VLAN
CISCO_VTP_NAME = "1.3.6.1.4.1.9.9.46.1.3.1.1.4"     # vtpVlanName, index = <domain>.<vlan>
CISCO_ACCESS_VLAN = "1.3.6.1.4.1.9.9.68.1.2.2.1.2"  # vmVlan: ifIndex -> access VLAN
CISCO_TRUNKING = "1.3.6.1.4.1.9.9.46.1.6.1.1.14"    # vlanTrunkPortDynamicStatus: 1 = trunking
CISCO_RESERVED = {1002, 1003, 1004, 1005}
MAX_VLANS = 512


def _octets(v) -> bytes:
    """A PortList as bytes, whether it came back as "ff:00:.." hex or as (accidentally printable) text."""
    if v is None:
        return b""
    t = str(v)
    parts = t.split(":")
    if all(len(x) == 2 for x in parts):
        try:
            return bytes(int(x, 16) for x in parts)
        except ValueError:
            pass
    return t.encode("latin-1", "ignore")


def portlist(v) -> list[int]:
    """Bridge port numbers set in a Q-BRIDGE PortList (the first octet's top bit is port 1)."""
    out = []
    for i, byte in enumerate(_octets(v)):
        for bit in range(8):
            if byte & (0x80 >> bit):
                out.append(i * 8 + bit + 1)
    return out


def _prefix(mask) -> int | None:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


async def ip_addresses(s) -> list[dict[str, Any]]:
    rows = await _cols(s, IP_ADDR, {"ifindex": 2, "mask": 3})
    out = []
    for ip, r in rows.items():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            continue
        out.append({"ip": ip, "prefix": _prefix(r.get("mask")), "ifindex": _int(r.get("ifindex"))})
    return out[:256]


async def vlans(s) -> list[dict[str, Any]]:
    """VLANs defined on the box, with the ports that carry each one untagged (access) or tagged (trunk)."""
    found: dict[int, dict[str, Any]] = {}

    def vlan(vid: int, name: Any = None) -> dict[str, Any]:
        v = found.setdefault(vid, {"id": vid, "name": None, "untagged": set(), "tagged": set()})
        if name and not v["name"]:
            v["name"] = str(name)[:64]
        return v

    static = await _cols(s, QB_STATIC, {"name": 1, "egress": 2, "untagged": 4})
    if static:
        bport = {k: _int(v) for k, v in (await _walk(s, BRIDGE_PORT)).items()}
        to_if = lambda n: bport.get(str(n)) or _int(n)   # noqa: E731 - many agents number bridge ports as ifIndex
        for idx, r in static.items():
            vid = _int(idx.split(".")[-1])
            if vid is None:
                continue
            v = vlan(vid, r.get("name"))
            untagged = {to_if(n) for n in portlist(r.get("untagged"))}
            v["untagged"] |= untagged
            v["tagged"] |= {to_if(n) for n in portlist(r.get("egress"))} - untagged
        for idx, pv in (await _walk(s, QB_PVID)).items():
            vid = _int(pv)
            if vid is not None and vid in found:
                found[vid]["untagged"].add(to_if(idx))
    else:
        for idx, name in (await _walk(s, CISCO_VTP_NAME)).items():
            vid = _int(idx.split(".")[-1])
            if vid is not None and vid not in CISCO_RESERVED:
                vlan(vid, name)
        if found:
            for idx, vid in (await _walk(s, CISCO_ACCESS_VLAN)).items():
                vid, ifx = _int(vid), _int(idx)
                if vid in found and ifx is not None:
                    found[vid]["untagged"].add(ifx)
            trunks = [_int(i) for i, st in (await _walk(s, CISCO_TRUNKING)).items() if _int(st) == 1]
            for v in found.values():
                v["tagged"] |= {t for t in trunks if t is not None}
    return [{"id": v["id"], "name": v["name"], "untagged": sorted(x for x in v["untagged"] if isinstance(x, int))[:256],
             "tagged": sorted(x for x in v["tagged"] if isinstance(x, int))[:256]}
            for v in sorted(found.values(), key=lambda v: v["id"])][:MAX_VLANS]


# ------------------------------------------------------------------ ARP and forwarding tables (MAC fingerprinting)
ARP = "1.3.6.1.2.1.4.22.1"               # ipNetToMediaTable, index = ifIndex.a.b.c.d: .2 MAC .4 type (2 = invalid)
QB_FDB = "1.3.6.1.2.1.17.7.1.2.2.1"      # dot1qTpFdbTable, index = FID.m1..m6: .2 bridge port .3 status
BR_FDB = "1.3.6.1.2.1.17.4.3.1"          # dot1dTpFdbTable, index = m1..m6: .2 bridge port .3 status
FDB_SKIP = {4}                           # status 4 = self: the switch's own MACs
MAX_ARP = 2048
MAX_FDB = 2000


def _mac_from_index(parts: list[str]) -> str:
    try:
        return norm_mac(bytes(int(x) for x in parts).hex()) if len(parts) == 6 else ""
    except ValueError:
        return ""


async def arp_table(s) -> list[dict[str, Any]]:
    """The box's ARP cache: which MAC answers for which IPv4 address, and on which interface."""
    rows = await _cols(s, ARP, {"mac": 2, "type": 4})
    out = []
    for idx, r in rows.items():
        parts = idx.split(".")
        if len(parts) != 5 or _int(r.get("type")) == 2:
            continue
        mac = from_snmp(r.get("mac"))
        try:
            ip = str(ipaddress.IPv4Address(".".join(parts[1:])))
        except ValueError:
            continue
        if mac and not is_multicast(mac):
            out.append({"ip": ip, "mac": mac, "ifindex": _int(parts[0])})
        if len(out) >= MAX_ARP:
            break
    return out


async def fdb_table(s) -> list[dict[str, Any]]:
    """MACs the switch has learned and the port each one is on (Q-BRIDGE-MIB, else BRIDGE-MIB).

    Cisco IOS keeps one BRIDGE-MIB per VLAN behind community@vlan indexing, which isn't walked here; those switches
    still report their LLDP/CDP neighbours."""
    out: list[dict[str, Any]] = []
    rows = await _cols(s, QB_FDB, {"port": 2, "status": 3})
    keyed = [(idx.split(".")[1:], _int(idx.split(".")[0]), r) for idx, r in rows.items()]
    if not rows:
        rows = await _cols(s, BR_FDB, {"port": 2, "status": 3})
        keyed = [(idx.split("."), None, r) for idx, r in rows.items()]
    if not rows:
        return out
    bport = {k: _int(v) for k, v in (await _walk(s, BRIDGE_PORT)).items()}
    for parts, fid, r in keyed:
        mac, port = _mac_from_index(parts), _int(r.get("port"))
        if not mac or is_multicast(mac) or not port or _int(r.get("status")) in FDB_SKIP:
            continue
        out.append({"mac": mac, "ifindex": bport.get(str(port)) or port, "vlan": fid})
        if len(out) >= MAX_FDB:
            break
    return out


# ------------------------------------------------------------------ system counters and disk I/O
async def _get(s, oids: list[str]) -> dict[str, Any]:
    try:
        return await s.get(oids)
    except Exception as exc:     # noqa: BLE001
        log.debug("get failed: %s", exc)
        return {}


async def system_stats(s) -> list[dict[str, Any]]:
    """Load, processes, swap and TCP/IP/UDP health. Counters come back raw for the server to turn into rates."""
    got: dict[str, Any] = {}
    oids = [o for _, o, *_ in SYSTEM] + [UCD_SWAP_TOTAL, UCD_SWAP_AVAIL]
    for i in range(0, len(oids), 12):
        got.update(await _get(s, oids[i:i + 12]))
    out: list[dict[str, Any]] = []
    for key, oid, name, unit, counter, scale in SYSTEM:
        v = got.get(oid)
        if not isinstance(v, int):
            continue
        row = {"key": key, "kind": "system", "name": name, "unit": unit, "status": "ok"}
        if counter:
            row.update(counter=True, raw=v, scale=scale, bits=32)
        else:
            row["value"] = round(v * scale, 2)
        out.append(row)
    total, avail = got.get(UCD_SWAP_TOTAL), got.get(UCD_SWAP_AVAIL)
    if isinstance(total, int) and total > 0 and isinstance(avail, int):
        out.append({"key": "sys.swap", "kind": "system", "name": "Swap used", "unit": "%", "status": "ok",
                    "value": round(100.0 * max(total - avail, 0) / total, 1)})
    return out


async def disk_io(s) -> list[dict[str, Any]]:
    """Bytes read and written per second for each physical disk (UCD diskIOTable, net-snmp on Linux and most NAS)."""
    rows = await _cols(s, DISKIO, {"device": 2, "read32": 3, "written32": 4, "read": 12, "written": 13})
    out: list[dict[str, Any]] = []
    for idx, r in sorted(rows.items(), key=lambda kv: _int(kv[0]) or 0):
        dev = str(r.get("device") or "")
        if not dev or dev.startswith(DISKIO_SKIP):
            continue
        for col, label in (("read", "read"), ("written", "write")):
            raw, bits = r.get(col), 64
            if not isinstance(raw, int):
                raw, bits = r.get(col + "32"), 32
            if not isinstance(raw, int):
                continue
            out.append({"key": f"dio.{idx}.{col}", "kind": "diskio", "name": f"{dev} {label}", "unit": "B/s",
                        "status": "ok", "counter": True, "raw": raw, "bits": bits, "scale": 1, "extra": {"disk": dev}})
        if len(out) >= 100:
            break
    # a disk that has never been read or written (an empty slot, a partition alias) is noise
    busy = {x["extra"]["disk"] for x in out if x["raw"]}
    return [x for x in out if x["extra"]["disk"] in busy]


# ------------------------------------------------------------------ custom OIDs
def sys_oid_matches(prefix: str | None, sys_object_id: str) -> bool:
    """Does a device's sysObjectID fall under a prefix such as 1.3.6.1.4.1.9 (Cisco)? An empty prefix matches all."""
    p = str(prefix or "").strip().strip(".")
    if not p:
        return True
    oid = str(sys_object_id or "").strip().strip(".")
    return oid == p or oid.startswith(p + ".")


async def custom_oids(s, defs: list[dict[str, Any]], sys_object_id: str = "") -> list[dict[str, Any]]:
    """Raw values for the custom OIDs the server assigned to this device.

    Each definition is ``{"id", "oid", "mode": "get"|"walk", "label_oid", "sys_object_id"}``. Returns rows of
    ``{"id", "index", "value", "label"}``; the server applies the type, scaling and names.
    """
    out: list[dict[str, Any]] = []
    defs = [d for d in defs or [] if isinstance(d, dict) and d.get("oid") and sys_oid_matches(d.get("sys_object_id"), sys_object_id)]
    gets = [d for d in defs if d.get("mode") != "walk"]
    for i in range(0, len(gets), 20):
        chunk = gets[i:i + 20]
        got = await _get(s, [str(d["oid"]) for d in chunk])
        if len(chunk) > 1 and all(v is None for v in got.values()):
            got = {}                                   # SNMPv1 fails a whole request on one bad OID: ask one at a time
            for d in chunk:
                got.update(await _get(s, [str(d["oid"])]))
        for d in chunk:
            v = got.get(str(d["oid"]))
            if v is not None:
                out.append({"id": d["id"], "index": "", "value": v, "label": None})
    for d in defs:
        if d.get("mode") != "walk" or len(out) >= MAX_CUSTOM_ROWS:
            continue
        values = await _walk(s, str(d["oid"]))
        labels = await _walk(s, str(d["label_oid"])) if d.get("label_oid") else {}
        for idx, v in list(values.items())[:200]:
            if v is not None:
                out.append({"id": d["id"], "index": idx, "value": v, "label": labels.get(idx)})
    return out[:MAX_CUSTOM_ROWS]


async def collect_extra(s, result: dict[str, Any], oids: list[dict[str, Any]] | None = None) -> None:
    """Add sensors, inventory, storage, system and disk I/O counters, custom OIDs, neighbours, IP addresses, VLANs
    and the ARP and forwarding tables to a poll result."""
    oid = str((result.get("system") or {}).get("sys_object_id") or "")
    ents = await entities(s)
    result["inventory"] = inventory_from(ents)
    result["sensors"] = await sensors(s, ents, oid)
    result["storage"] = await storage(s)
    result["system_stats"] = await system_stats(s)
    result["disk_io"] = await disk_io(s)
    if oids is not None:
        result["custom"] = await custom_oids(s, oids, oid)
    result["neighbors"] = await neighbours(s, result.get("ports") or [])
    result["ip_addrs"] = await ip_addresses(s)
    result["vlans"] = await vlans(s)
    result["arp"] = await arp_table(s)
    result["fdb"] = await fdb_table(s)
