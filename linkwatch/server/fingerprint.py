"""What a MAC address says about a device: the maker of its network chip, and a guess at what kind of box it is.

The vendor comes from the IEEE OUI registry that ships with the ``netaddr`` package (no network lookups). The guess
is only a hint: a Brother or Lexmark MAC is almost always a printer, a Hikvision or Axis one a camera, an APC or
Eaton one a UPS card, a VMware or Proxmox one a virtual machine. Vendors that make many kinds of things (Dell, HP,
Intel, Samsung) give a vendor but no type. Randomised private addresses (phones and laptops on Wi-Fi) have no
vendor at all and are labelled as such.

Used by discovery (to type hosts that answer ping but not SNMP), the map's client nodes, the device page and the
UniFi client list when the controller didn't name the vendor.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from ..common.mac import is_multicast, is_private, is_shared, norm_mac

try:                                   # the registry ships with netaddr; without it we still flag private MACs
    from netaddr import EUI
    from netaddr.core import NotRegisteredError
except ImportError:                    # pragma: no cover - netaddr is in requirements-server.txt
    EUI = None
    NotRegisteredError = Exception

PRIVATE = "Private address"

# Prefixes the registry doesn't name helpfully (locally administered, or registered to a broad parent company)
_PREFIX = {
    "52:54:00": "QEMU/KVM",
    "00:15:5d": "Microsoft Hyper-V",
    "00:16:3e": "Xen",
    "08:00:27": "VirtualBox",
    "00:1c:42": "Parallels",
    "02:42:": "Docker",
}

# Long registry names shortened to what people call the company
_SHORT = [
    (r"american power conversion|^apc\b", "APC"), (r"hikvision", "Hikvision"), (r"dahua", "Dahua"), (r"uniview", "Uniview"),
    (r"hewlett packard enterprise", "HPE"), (r"hewlett[ -]packard|^hp inc", "HP"), (r"cisco systems|^cisco\b", "Cisco"),
    (r"cisco meraki|meraki", "Meraki"), (r"super ?micro", "Supermicro"), (r"raspberry pi", "Raspberry Pi"),
    (r"proxmox", "Proxmox"), (r"vmware", "VMware"), (r"seiko epson|^epson", "Epson"), (r"brother", "Brother"),
    (r"intel corporat", "Intel"), (r"^apple", "Apple"), (r"samsung electronics", "Samsung"), (r"routerboard|mikrotik", "MikroTik"),
    (r"tp-?link", "TP-Link"), (r"palo alto", "Palo Alto Networks"), (r"fortinet", "Fortinet"), (r"ubiquiti", "Ubiquiti"),
    (r"juniper", "Juniper"), (r"aruba", "Aruba"), (r"ruckus", "Ruckus"), (r"synology", "Synology"), (r"qnap", "QNAP"),
    (r"axis communications", "Axis"), (r"polycom|^poly\b", "Poly"), (r"yealink", "Yealink"), (r"sonicwall", "SonicWall"),
    (r"lexmark", "Lexmark"), (r"xerox", "Xerox"), (r"kyocera", "Kyocera"), (r"ricoh", "Ricoh"), (r"canon", "Canon"),
    (r"konica minolta", "Konica Minolta"), (r"zebra technologies", "Zebra"), (r"eaton", "Eaton"), (r"cyber ?power", "CyberPower"),
    (r"vertiv|liebert", "Vertiv"), (r"tripp ?lite", "Tripp Lite"), (r"dell\b", "Dell"), (r"lenovo", "Lenovo"),
    (r"espressif", "Espressif"), (r"google", "Google"), (r"amazon", "Amazon"), (r"sonos", "Sonos"), (r"roku", "Roku"),
    (r"microsoft", "Microsoft"), (r"netgear", "NETGEAR"), (r"d-link", "D-Link"), (r"zyxel", "Zyxel"), (r"arista", "Arista"),
    (r"extreme networks", "Extreme Networks"), (r"watchguard", "WatchGuard"), (r"check ?point", "Check Point"),
    (r"sophos", "Sophos"), (r"netgate", "Netgate"), (r"cambium", "Cambium"), (r"grandstream", "Grandstream"),
    (r"mitel", "Mitel"), (r"avaya", "Avaya"), (r"reolink", "Reolink"), (r"hanwha|samsung techwin", "Hanwha Vision"),
    (r"vivotek", "Vivotek"), (r"mobotix", "Mobotix"), (r"verkada", "Verkada"), (r"avigilon", "Avigilon"),
    (r"netapp", "NetApp"), (r"asustor", "Asustor"),
]
_SHORT_RE = [(re.compile(p, re.IGNORECASE), name) for p, name in _SHORT]
_SUFFIX = re.compile(r"[\s,.]+(inc|incorporated|corp|corporation|corporate|co|company|ltd|limited|llc|gmbh|ag|ab|sa|s\.a|"
                     r"bv|b\.v|oy|srl|spa|plc|pty|kg|technology|technologies|electronics|international)\.?$", re.IGNORECASE)

# vendor (as returned by vendor()) -> (kind, device type for discovery or None)
_KINDS = [
    ("Printer", "Printer", r"^(brother|epson|lexmark|xerox|kyocera|ricoh|canon|konica minolta|zebra|oki data|sharp corp)"),
    ("Camera", "Camera", r"^(hikvision|dahua|axis|uniview|reolink|hanwha vision|vivotek|mobotix|verkada|avigilon|amcrest|ezviz|"
                         r"arlo|milestone|bosch security)"),
    ("UPS / PDU", "Power", r"^(apc|eaton|cyberpower|vertiv|tripp lite|raritan|server technology|minuteman)"),
    ("NAS", "Storage", r"^(synology|qnap|netapp|asustor|drobo|pure storage|nimble)"),
    ("Firewall", "Firewall", r"^(fortinet|palo alto networks|sonicwall|watchguard|check point|sophos|netgate|barracuda)"),
    ("Access point", "Wireless", r"^(ruckus|cambium|aerohive|mist systems)"),
    ("Network gear", "Network", r"^(cisco|juniper|arista|aruba|ubiquiti|mikrotik|netgear|d-link|zyxel|extreme networks|meraki|"
                                r"allied telesis|edgecore|brocade)"),
    ("IP phone", "Other", r"^(poly|yealink|grandstream|mitel|avaya|aastra|snom|fanvil|htek|obihai|spectralink|algo)"),
    ("Virtual machine", "Server", r"^(vmware|proxmox|qemu/kvm|microsoft hyper-v|xen|virtualbox|parallels)"),
    ("Container", None, r"^docker$"),
    ("Single-board computer", "Server", r"^raspberry pi"),
    ("Server", "Server", r"^supermicro"),
    ("Apple device", None, r"^apple"),
    ("IoT device", None, r"^(espressif|tuya|shelly|sonos|roku|ecobee|nest labs|ring|wyze|amazon technologies)"),
]
_KINDS_RE = [(kind, dtype, re.compile(p, re.IGNORECASE)) for kind, dtype, p in _KINDS]


def _shorten(org: str) -> str:
    org = " ".join(str(org or "").split())
    for rx, name in _SHORT_RE:
        if rx.search(org):
            return name
    prev = None
    while prev != org:
        prev, org = org, _SUFFIX.sub("", org).strip(" ,.")
    if org.isupper() and len(org) > 4:
        org = org.title()
    return org[:64]


@lru_cache(maxsize=8192)
def _registry(oui: str) -> str | None:
    if EUI is None:
        return None
    try:
        org = EUI(oui + ":00:00:00").oui.registration().org
    except (NotRegisteredError, IndexError, ValueError, AttributeError):
        return None
    org = str(org or "").strip()
    return _shorten(org) if org and org.lower() != "private" else None


def vendor(mac: Any) -> str | None:
    """Short maker name for a MAC ('Intel', 'Hikvision', 'APC'), PRIVATE for a randomised address, else None."""
    m = norm_mac(mac)
    if not m or is_multicast(m):
        return None
    for prefix, name in _PREFIX.items():
        if m.startswith(prefix):
            return name
    if is_private(m):
        return PRIVATE
    return _registry(m[:8])


def kind_of(vendor_name: str | None) -> tuple[str | None, str | None]:
    """(kind, discovery device type) for a vendor name, e.g. ('Printer', 'Printer') for Brother."""
    if not vendor_name or vendor_name == PRIVATE:
        return None, None
    for kind, dtype, rx in _KINDS_RE:
        if rx.search(vendor_name):
            return kind, dtype
    return None, None


def fingerprint(mac: Any) -> dict[str, Any]:
    """Everything the MAC says: ``{"mac", "vendor", "private", "shared", "kind", "type"}``.

    ``private`` is a randomised address (expect the device to come back under another MAC later), ``shared`` a
    VRRP/HSRP/CARP virtual router address, ``kind`` a human label ('Printer', 'Virtual machine') and ``type`` the
    discovery device type it suggests (or None when the vendor makes too many kinds of things to say)."""
    m = norm_mac(mac)
    v = vendor(m)
    kind, dtype = kind_of(v)
    if m and is_shared(m):
        kind, dtype = "Virtual router address", None
    return {"mac": m or None, "vendor": v, "private": bool(m) and is_private(m) and v == PRIVATE, "shared": bool(m) and is_shared(m),
            "kind": kind, "type": dtype}


def type_for(mac: Any, current: str | None) -> str | None:
    """The device type to use for a discovered host: the MAC's hint when SNMP gave nothing better than 'Network'."""
    hint = fingerprint(mac)["type"]
    if current and current != "Network":
        return current
    return hint or current


# ---------------------------------------------------------------- where MACs were seen
def mac_by_ip(s) -> dict[str, dict[str, Any]]:
    """IPv4 address -> ``{"mac", "source", "hostname"}`` from everything that has seen the address answer.

    Sources, weakest first so a better one overwrites: ARP caches polled over SNMP from routers, firewalls and layer 3
    switches; DHCP leases from pfSense and VyOS; UniFi's client list."""
    from sqlalchemy import select

    from .models import Device, Integration
    out: dict[str, dict[str, Any]] = {}
    for name, extra in s.execute(select(Device.hostname, Device.extra).where(Device.extra.is_not(None))):
        for r in (extra or {}).get("arp") or []:
            m = norm_mac(r.get("mac"))
            if m and r.get("ip"):
                out[str(r["ip"])] = {"mac": m, "source": f"ARP on {name}", "hostname": None}
    for integ in s.scalars(select(Integration).where(Integration.enabled.is_(True))):
        data = integ.data if isinstance(integ.data, dict) else {}
        for key, label in (("leases", "DHCP lease"), ("clients", "client list")):
            for r in data.get(key) or []:
                if not isinstance(r, dict):
                    continue
                m = norm_mac(r.get("mac"))
                if m and r.get("ip"):
                    out[str(r["ip"])] = {"mac": m, "source": f"{label} on {integ.name}", "hostname": r.get("hostname") or None}
    return out


def known_macs(s) -> dict[str, int]:
    """MAC -> device id for every monitored device's own addresses (base MAC and interface MACs)."""
    from sqlalchemy import select

    from .models import Device
    from .topology import device_macs
    out: dict[str, int] = {}
    for d in s.scalars(select(Device).where(Device.extra.is_not(None))):
        for m in device_macs(d):
            out.setdefault(m, d.id)
    return out


def hosts_seen(s, dev) -> list[dict[str, Any]]:
    """Hosts behind a device, from its forwarding table (which port) and ARP cache (which address), fingerprinted.

    One row per MAC: ``{"mac", "ip", "port", "vlan", "vendor", "kind", "private", "shared", "device_id", "count"}``,
    where ``count`` is how many MACs share that port (one or two on an access port; many on an uplink)."""
    from sqlalchemy import select

    from .models import Device
    extra = dev.extra if isinstance(dev.extra, dict) else {}
    ports = {p.ifindex: p.name for p in dev.ports}
    per_port: dict[Any, int] = {}
    rows: dict[str, dict[str, Any]] = {}
    for r in extra.get("fdb") or []:
        m = norm_mac(r.get("mac"))
        if not m:
            continue
        per_port[r.get("ifindex")] = per_port.get(r.get("ifindex"), 0) + 1
        rows.setdefault(m, {"mac": m, "ip": None, "ifindex": r.get("ifindex"), "vlan": r.get("vlan")})
    for r in extra.get("arp") or []:
        m = norm_mac(r.get("mac"))
        if not m:
            continue
        row = rows.setdefault(m, {"mac": m, "ip": None, "ifindex": r.get("ifindex"), "vlan": None})
        row["ip"] = row["ip"] or r.get("ip")
    known = known_macs(s)
    by_ip = {ip: did for ip, did in s.execute(select(Device.ip, Device.id).where(Device.ip.is_not(None)))}
    own = set(norm_mac(m) for m in extra.get("macs") or [])
    out = []
    for m, row in rows.items():
        if m in own:
            continue
        f = fingerprint(m)
        out.append({**row, **{k: f[k] for k in ("vendor", "kind", "private", "shared")},
                    "port": ports.get(row["ifindex"]) or (f"ifIndex {row['ifindex']}" if row["ifindex"] is not None else None),
                    "count": per_port.get(row["ifindex"]), "device_id": known.get(m) or by_ip.get(row["ip"] or "")})
    out.sort(key=lambda r: (not isinstance(r["ifindex"], int), r["ifindex"] if isinstance(r["ifindex"], int) else 0, r["mac"]))
    return out
