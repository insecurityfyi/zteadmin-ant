"""MAC address helpers shared by the poller and the server.

A MAC says two useful things about the box it belongs to: which company made its network chip (the first three
octets, the OUI) and whether it is a real burned-in address at all. Phones, tablets and laptops on Wi-Fi now use a
random "private" address per network, which has the locally administered bit set and no vendor behind it.
First-hop redundancy protocols (VRRP, CARP, HSRP, GLBP) share one virtual MAC between two or more routers, so
those addresses never identify a single box.
"""
from __future__ import annotations

import re
from typing import Any

_HEX = re.compile(r"[^0-9a-f]")
# virtual router MACs: shared by every member of the group, so they can't say which box is which
_SHARED = (
    "00:00:5e:00:01:",              # VRRP (IPv4) and CARP
    "00:00:5e:00:02:",              # VRRP (IPv6)
    "00:00:0c:07:ac:",              # HSRP v1
    "00:00:0c:9f:f",                # HSRP v2
    "00:07:b4:00:01:",              # GLBP
    "00:05:73:a0:0",                # HSRP for IPv6
)


def norm_mac(v: Any) -> str:
    """'AA-BB-CC-DD-EE-FF', 'aabb.ccdd.eeff' and 'aa:bb:cc:dd:ee:ff' all become 'aa:bb:cc:dd:ee:ff'.

    Anything that isn't six octets, and the all-zero and broadcast addresses, become ''."""
    h = _HEX.sub("", str(v or "").lower())
    if len(h) != 12 or h in ("000000000000", "ffffffffffff"):
        return ""
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def from_snmp(v: Any) -> str:
    """A PhysAddress/MacAddress value as the poller's SNMP layer returns it.

    Non-printable octet strings arrive as 'aa:bb:..' hex, but a MAC whose six bytes happen to be printable
    ('PQRSTU') arrives as text; turn that back into hex."""
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray)):
        return norm_mac(bytes(v).hex()) if len(v) == 6 else ""
    t = str(v)
    m = norm_mac(t)
    if m:
        return m
    raw = t.encode("latin-1", "ignore")
    return norm_mac(raw.hex()) if len(raw) == 6 else ""


def _first_octet(mac: str) -> int:
    return int(mac[:2], 16)


def is_multicast(mac: Any) -> bool:
    m = norm_mac(mac)
    return bool(m) and bool(_first_octet(m) & 0x01)


def is_local(mac: Any) -> bool:
    """Locally administered: set by software, not burned in. Covers Wi-Fi private addresses and most VMs."""
    m = norm_mac(mac)
    return bool(m) and bool(_first_octet(m) & 0x02)


def is_private(mac: Any) -> bool:
    """A randomised (private) client address: locally administered unicast.

    Phones and laptops (iOS, Android, Windows, macOS) pick one per network and may rotate it, so the same device can
    show up under several MACs over time."""
    m = norm_mac(mac)
    return bool(m) and is_local(m) and not is_multicast(m)


def is_shared(mac: Any) -> bool:
    """A first-hop redundancy virtual MAC (VRRP, CARP, HSRP, GLBP), owned by a group of routers rather than one."""
    m = norm_mac(mac)
    return bool(m) and m.startswith(_SHARED)


def is_identity(mac: Any) -> bool:
    """Good enough to say two records are the same box: a burned-in unicast address no other box shares."""
    m = norm_mac(mac)
    return bool(m) and not is_multicast(m) and not is_local(m) and not is_shared(m)
