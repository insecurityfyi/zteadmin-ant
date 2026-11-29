"""Starlink dish (and optionally the Starlink router) over its local API, called by a poller.

Every Starlink dish answers on 192.168.100.1 with no login, from any network that can route to it. The API is gRPC
(``SpaceX.API.Device.Device/Handle``): native gRPC over HTTP/2 on port 9200 (what ``grpcurl`` uses) and gRPC-Web on
port 9201 (what Starlink's own local web page uses). VisCon1 speaks gRPC-Web, which is plain HTTP/1.1 POSTs, so the
poller needs no gRPC library: a request is one protobuf message in a 5-byte frame, and so is the answer.

  POST http://192.168.100.1:9201/SpaceX.API.Device.Device/Handle
  content-type: application/grpc-web+proto, x-grpc-web: 1
  body: 0x00, 4-byte big-endian length, then a ``Request`` message

Requests used (the ``Request.request`` oneof field number, with an empty message):

  get_status   1004  dish: DishGetStatusResponse (2004); router: WifiGetStatusResponse (3004)
  get_history  1007  dish: DishGetHistoryResponse (2006), one sample a second in ring buffers
  reboot       1001  dish or router (control)
  dish_stow    2002  stow the dish flat, or with ``unstow`` = true point it back up (control)

Field numbers come from the protobuf definitions the dish publishes over gRPC server reflection (as captured by the
open-source starlink-grpc-tools and starlink-rs projects). Fields added in newer firmware (outage, GPS, Ethernet speed,
software update state, the later alerts) are read when present and simply missing on older firmware; an alert this
module doesn't know yet still shows, as "Alert #n". Wi-Fi settings on the router are not exposed without the
Starlink app's signed login, so the router side is status and reboot only.

Nothing here has been run against a real dish yet; it is covered by tests against those message shapes only.
"""
from __future__ import annotations

import struct
import sys
import time
from typing import Any
from urllib.parse import unquote

import httpx

from .base import Field, Integration, IntegrationError, Record

PATH = "/SpaceX.API.Device.Device/Handle"
DISH_DEFAULT = "192.168.100.1"
DISH_PORT = 9201                 # gRPC-Web; 9200 is native gRPC
ROUTER_PORT = 9001               # the router's gRPC-Web port; 9000 is native gRPC
HISTORY_WINDOW = 900             # seconds of history summarised (15 minutes)

# Request oneof fields
REQ_REBOOT, REQ_GET_STATUS, REQ_GET_HISTORY, REQ_DISH_STOW = 1001, 1004, 1007, 2002
# Response oneof fields
RESP_DISH_STATUS, RESP_DISH_HISTORY, RESP_WIFI_STATUS = 2004, 2006, 3004

GRPC_CODES = {1: "cancelled", 2: "unknown error", 3: "invalid argument", 4: "deadline exceeded", 5: "not found",
              7: "permission denied", 8: "resource exhausted", 9: "failed precondition", 12: "not supported by this firmware",
              13: "internal error", 14: "unavailable", 16: "unauthenticated"}

# DishOutage.Cause; newer firmware may add more, shown as "cause N"
OUTAGE_CAUSES = {0: "Unknown", 1: "Booting", 2: "Stowed", 3: "Thermal shutdown", 4: "Searching (no schedule)",
                 5: "No satellites", 6: "Obstructed", 7: "No downlink", 8: "No pings", 9: "Actuator activity",
                 10: "Cable test", 11: "Sleeping"}
# the deprecated DishState that older firmware sends instead of an outage
DISH_STATES = {0: "Unknown", 1: "Connected", 2: "Searching", 3: "Booting"}
UPDATE_STATES = {0: "Unknown", 1: "Idle", 2: "Downloading", 3: "Pre-check", 4: "Writing", 5: "Post-check",
                 6: "Reboot required", 7: "Disabled", 8: "Faulted"}

# DishAlerts: field number -> (key, label, worth a warning). Field n is bit n-1 of starlink-grpc-tools' alert mask.
ALERTS: dict[int, tuple[str, str, bool]] = {
    1: ("motors_stuck", "Motors stuck", True),
    2: ("thermal_shutdown", "Thermal shutdown", True),
    3: ("thermal_throttle", "Thermal throttling", True),
    4: ("unexpected_location", "Unexpected location", True),
    5: ("mast_not_near_vertical", "Mast not near vertical", True),
    6: ("slow_ethernet_speeds", "Slow Ethernet (under 1 Gbps)", True),
    7: ("roaming", "Roaming", False),
    8: ("install_pending", "Software update waiting to install", False),
    9: ("is_heating", "Heating (snow melt)", False),
    10: ("power_supply_thermal_throttle", "Power supply thermal throttling", True),
    11: ("is_power_save_idle", "Power save idle", False),
    12: ("moving_while_not_mobile", "Moving without a mobile plan", True),
    13: ("moving_fast_while_not_aviation", "Moving too fast for the plan", True),
    14: ("dbf_telem_stale", "Beamformer telemetry stale", True),
    15: ("moving_too_fast_for_policy", "Moving too fast for the plan", True),
    16: ("low_motor_current", "Low motor current", True),
    17: ("lower_signal_than_predicted", "Signal lower than predicted", True),
    18: ("slow_ethernet_speeds_100", "Slow Ethernet (under 100 Mbps)", True),
    19: ("obstruction_map_reset", "Obstruction map reset", False),
    20: ("dish_water_detected", "Water detected in the dish", True),
    21: ("router_water_detected", "Water detected in the router", True),
    22: ("upsu_router_port_slow", "Router port on the power supply is slow", True),
    23: ("no_ethernet_link", "No Ethernet link", True),
}


# ------------------------------------------------------------------ protobuf, just enough of it
def _varint(n: int) -> bytes:
    out = bytearray()
    n &= (1 << 64) - 1
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def field_bytes(num: int, payload: bytes = b"") -> bytes:
    """A length-delimited field (an embedded message), e.g. ``field_bytes(1004)`` is ``get_status {}``."""
    return _varint((num << 3) | 2) + _varint(len(payload)) + payload


def field_bool(num: int, value: bool) -> bytes:
    return _varint(num << 3) + _varint(1 if value else 0)


def _read_varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = n = 0
    while True:
        if i >= len(buf) or shift > 63:
            raise ValueError("truncated varint")
        b = buf[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, i
        shift += 7


Msg = dict[int, list[tuple[int, Any]]]


def decode(buf: bytes) -> Msg:
    """{field number: [(wire type, value), ...]}. Varints are ints, length-delimited fields bytes, fixed32/64 raw bytes."""
    out: Msg = {}
    i = 0
    while i < len(buf):
        key, i = _read_varint(buf, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _read_varint(buf, i)
        elif wt == 1:
            v, i = buf[i:i + 8], i + 8
        elif wt == 2:
            ln, i = _read_varint(buf, i)
            v, i = buf[i:i + ln], i + ln
        elif wt == 5:
            v, i = buf[i:i + 4], i + 4
        else:
            raise ValueError(f"unsupported wire type {wt}")
        if i > len(buf):
            raise ValueError("truncated message")
        out.setdefault(num, []).append((wt, v))
    return out


def _last(m: Msg, num: int) -> tuple[int, Any] | None:
    vals = m.get(num)
    return vals[-1] if vals else None


def has(m: Msg, num: int) -> bool:
    return bool(m.get(num))


def f32(m: Msg, num: int) -> float | None:
    v = _last(m, num)
    if v is None or v[0] != 5 or len(v[1]) != 4:
        return None
    x = struct.unpack("<f", v[1])[0]
    return None if x != x else x        # NaN -> None


def uint(m: Msg, num: int) -> int | None:
    v = _last(m, num)
    return v[1] if v is not None and v[0] == 0 else None


def sint(m: Msg, num: int) -> int | None:
    """int32/int64: negatives arrive as 10-byte two's complement varints."""
    n = uint(m, num)
    return n - (1 << 64) if n is not None and n >= 1 << 63 else n


def flag(m: Msg, num: int) -> bool | None:
    n = uint(m, num)
    return None if n is None else bool(n)


def text(m: Msg, num: int) -> str | None:
    v = _last(m, num)
    if v is None or v[0] != 2:
        return None
    try:
        return v[1].decode("utf-8", "replace")
    except AttributeError:
        return None


def sub(m: Msg, num: int) -> Msg:
    v = _last(m, num)
    if v is None or v[0] != 2:
        return {}
    try:
        return decode(v[1])
    except ValueError:
        return {}


def floats(m: Msg, num: int) -> list[float]:
    """A repeated float, packed (proto3's default) or not."""
    out: list[float] = []
    for wt, v in m.get(num) or []:
        if wt == 2:
            out += [x for (x,) in struct.iter_unpack("<f", v[: len(v) - len(v) % 4])]
        elif wt == 5:
            out.append(struct.unpack("<f", v)[0])
    return out


def bools(m: Msg, num: int) -> list[bool]:
    out: list[bool] = []
    for wt, v in m.get(num) or []:
        if wt == 2:
            i = 0
            while i < len(v):
                n, i = _read_varint(v, i)
                out.append(bool(n))
        elif wt == 0:
            out.append(bool(v))
    return out


def frame(message: bytes) -> bytes:
    return b"\x00" + struct.pack(">I", len(message)) + message


def unframe(body: bytes) -> tuple[list[bytes], dict[str, str]]:
    """gRPC-Web response body -> (messages, trailers)."""
    msgs: list[bytes] = []
    trailers: dict[str, str] = {}
    i = 0
    while i + 5 <= len(body):
        flags, ln = body[i], struct.unpack(">I", body[i + 1:i + 5])[0]
        chunk = body[i + 5:i + 5 + ln]
        i += 5 + ln
        if flags & 0x80:
            for line in chunk.decode("latin-1").split("\r\n"):
                k, sep, v = line.partition(":")
                if sep:
                    trailers[k.strip().lower()] = v.strip()
        else:
            msgs.append(chunk)
    return msgs, trailers


# ------------------------------------------------------------------ helpers
def address(value: str | None, default_host: str | None, port: int) -> str | None:
    """'192.168.100.1', '192.168.100.1:9201' or 'http://192.168.100.1:9201/' -> 'http://host:port'. Blank -> default."""
    v = (value or "").strip().rstrip("/") or (default_host or "")
    if not v:
        return None
    if not v.startswith(("http://", "https://")):
        v = "http://" + v
    url = httpx.URL(v)
    if not url.host:
        raise IntegrationError(f"Not an address: {value!r}")
    return f"{url.scheme}://{url.host}:{url.port or port}"


def _pct(fraction: float | None, digits: int = 2) -> float | None:
    return None if fraction is None else round(max(0.0, fraction) * 100.0, digits)


def _r(v: float | None, digits: int = 1) -> float | None:
    return None if v is None else round(v, digits)


def summarise_history(h: Msg, window: int = HISTORY_WINDOW) -> dict[str, Any] | None:
    """Drop rate, latency and outage seconds over the last ``window`` one-second samples."""
    drops = floats(h, 1001)
    if not drops:
        return None
    lat, down, up, obst = floats(h, 1002), floats(h, 1003), floats(h, 1004), bools(h, 1007)
    size = len(drops)
    current = uint(h, 1) or 0
    n = min(window, size, current or size)
    # ring buffers: the newest sample is at (current - 1) % size
    idx = [((current or size) - 1 - k) % size for k in range(n)]

    def pick(seq, i):
        return seq[i] if i < len(seq) else None
    d = [pick(drops, i) for i in idx]
    d = [x for x in d if x is not None]
    l_ok = [pick(lat, i) for i in idx if (pick(drops, i) or 0) < 1]
    l_ok = [x for x in l_ok if x is not None and x > 0]
    dn = [x for x in (pick(down, i) for i in idx) if x is not None]
    upl = [x for x in (pick(up, i) for i in idx) if x is not None]
    ob = [x for x in (pick(obst, i) for i in idx) if x is not None]
    return {
        "seconds": n,
        "drop_pct": _r(100.0 * sum(d) / len(d), 2) if d else None,
        "outage_s": sum(1 for x in d if x >= 1),
        "latency_ms": _r(sum(l_ok) / len(l_ok)) if l_ok else None,
        "latency_max_ms": _r(max(l_ok)) if l_ok else None,
        "down_peak_bps": max(dn) if dn else None,
        "up_peak_bps": max(upl) if upl else None,
        "obstructed_s": sum(1 for x in ob if x) if ob else None,
    }


def parse_dish_status(m: Msg) -> dict[str, Any]:
    info, state = sub(m, 1), sub(m, 2)
    obst, alerts_m, outage, gps = sub(m, 1004), sub(m, 1005), sub(m, 1014), sub(m, 1015)
    alerts, unknown = [], []
    for num, vals in sorted(alerts_m.items()):
        if not any(wt == 0 and v for wt, v in vals):
            continue
        if num in ALERTS:
            key, label, warn = ALERTS[num]
            alerts.append({"key": key, "label": label, "warn": warn})
        else:
            unknown.append(num)
            alerts.append({"key": f"alert_{num}", "label": f"Alert #{num}", "warn": True})
    drop = f32(m, 1003)
    if outage:
        cause_n = uint(outage, 1) or 0
        online, cause = False, OUTAGE_CAUSES.get(cause_n, f"cause {cause_n}")
    elif has(m, 1006) and uint(m, 1006) != 1:
        online, cause = False, DISH_STATES.get(uint(m, 1006) or 0, "Unknown")
    elif drop is not None and drop >= 1.0 and not f32(m, 1009):
        online, cause = False, "No pings"
    else:
        online, cause = True, None
    if flag(m, 1010) and online:
        online, cause = False, "Stowed"
    outage_start = uint(outage, 2)
    upd = uint(m, 1026)
    return {
        "id": text(info, 1), "hardware": text(info, 2), "software": text(info, 3), "country": text(info, 4),
        "uptime_s": uint(state, 1),
        "online": online, "state": "Connected" if online else cause, "outage_cause": cause,
        "outage_since": int(outage_start / 1e9) if outage_start else None,
        "latency_ms": _r(f32(m, 1009)), "drop_pct": _pct(drop),
        "down_bps": _r(f32(m, 1007), 0), "up_bps": _r(f32(m, 1008), 0),
        "obstructed_pct": _pct(f32(obst, 1)), "currently_obstructed": flag(obst, 5),
        "obstruction_duration_s": _r(f32(obst, 6)), "obstruction_interval_s": _r(f32(obst, 7), 0),
        "obstruction_valid_s": _r(f32(obst, 4), 0),
        "seconds_to_slot": _r(f32(m, 1002)),
        "azimuth": _r(f32(m, 1011)), "elevation": _r(f32(m, 1012)),
        "stow_requested": bool(flag(m, 1010)),
        "snr_ok": flag(m, 1018),
        "eth_speed_mbps": sint(m, 1016),
        "gps_valid": flag(gps, 1), "gps_sats": uint(gps, 2),
        "update_state": UPDATE_STATES.get(upd, f"state {upd}") if upd is not None else None,
        "reboot_ready": flag(m, 1030),
        "alerts": alerts, "unknown_alerts": unknown,
    }


def parse_router_status(m: Msg) -> dict[str, Any]:
    info, state = sub(m, 3), sub(m, 4)
    return {"id": text(info, 1), "hardware": text(info, 2), "software": text(info, 3), "uptime_s": uint(state, 1),
            "serial": text(m, 1001), "sku": text(m, 1002), "wan_ip": text(m, 1003),
            "drop_pct": _pct(f32(m, 1004)), "latency_ms": _r(f32(m, 1005)), "clients": len(m.get(2) or [])}


def fmt_bps(v: float | None) -> str:
    if v is None:
        return "–"
    for f, u in ((1e9, "Gbps"), (1e6, "Mbps"), (1e3, "kbps")):
        if v >= f:
            return f"{v / f:.1f} {u}"
    return f"{v:.0f} bps"


def dish_detail(d: dict[str, Any], hist: dict[str, Any] | None) -> str:
    if not d["online"]:
        return f"Offline: {d['outage_cause'] or 'unknown'}"
    bits = ["Online"]
    lat = (hist or {}).get("latency_ms") or d.get("latency_ms")
    if lat is not None:
        bits.append(f"{lat:.0f} ms")
    drop = (hist or {}).get("drop_pct")
    drop = d.get("drop_pct") if drop is None else drop
    if drop is not None:
        bits.append(f"{drop:.1f}% drops")
    if d.get("obstructed_pct") is not None:
        bits.append(f"{d['obstructed_pct']:.1f}% obstructed")
    warn = [a["label"] for a in d["alerts"] if a["warn"]]
    if warn:
        bits.append(", ".join(warn))
    return " · ".join(bits)


# ------------------------------------------------------------------ the integration
class Action:
    def __init__(self, label: str, target: str, confirm: str | None, help: str = ""):
        self.label, self.target, self.confirm, self.help = label, target, confirm, help


ACTIONS: dict[str, Action] = {
    "dish_reboot": Action("Reboot dish", "dish", "typed",
                          help="The internet over Starlink drops for a few minutes while the dish restarts and reconnects."),
    "dish_stow": Action("Stow dish", "dish", "yes",
                        help="Lays the dish flat for moving it or clearing snow. Starlink internet stops until you unstow it."),
    "dish_unstow": Action("Unstow dish", "dish", None, help="Points the dish back at the sky; it reconnects in a minute or two."),
    "router_reboot": Action("Reboot router", "router", "typed",
                            help="Wi-Fi and every device on the Starlink router drop until it is back, about two minutes."),
}


class Starlink(Integration):
    kind = "starlink"
    label = "Starlink"
    runs_on = "poller"
    description = ("Local dish API (no login): online state, latency, drops, throughput, obstructions, alerts and firmware, "
                   "with reboot and stow. Feeds the Starlink box on the map.")
    fields = [
        Field("host", "Dish address", default=DISH_DEFAULT,
              help="Always 192.168.100.1. The poller must be able to route to it: see the setup steps. "
                   "Port 9201 (gRPC-Web) is assumed; add :port only if you tunnel it elsewhere."),
        Field("router_host", "Starlink router address", required=False,
              help="Only if the poller sits on the Starlink router's own network (not bypass mode), e.g. 192.168.1.1. "
                   "Adds the router's firmware, uptime and Wi-Fi client count, and a router reboot button."),
        Field("isp_name", "ISP name on the map and speed tests", required=False, default="Starlink Satellite",
              help="The Internet provider box and speed test ISP this dish belongs to. Leave blank to match any ISP "
                   "named Starlink."),
        Field("allow_control", "Allow control actions", "bool", required=False, default=False,
              help="Lets admins reboot the dish (and router) and stow or unstow the dish. Every action is confirmed "
                   "and written to the audit log."),
    ]

    def __init__(self, config: dict[str, Any], http: httpx.Client | None = None):
        super().__init__(config, http)
        if self._own_http:
            self.http.timeout = httpx.Timeout(10.0)      # a dish that doesn't answer in 10 s isn't going to
        self.dish = address(config.get("host"), DISH_DEFAULT, DISH_PORT)
        self.router = address(config.get("router_host"), None, ROUTER_PORT)
        self.errors: list[str] = []

    # -------------------------------------------------------------- transport
    def call(self, base: str, request: bytes, what: str = "dish", timeout: float | None = None) -> Msg:
        """Send one Request and return the decoded Response."""
        host = httpx.URL(base).host
        try:
            resp = self.http.post(base + PATH, content=frame(request), timeout=timeout,
                                  headers={"content-type": "application/grpc-web+proto", "x-grpc-web": "1",
                                           "accept": "application/grpc-web+proto"})
        except httpx.HTTPError as exc:
            raise IntegrationError(f"Could not reach the Starlink {what} at {host} ({exc.__class__.__name__}). "
                                   "Check the poller has a route to it; see the setup steps.") from exc
        if resp.status_code >= 400:
            raise IntegrationError(f"The Starlink {what} at {host} returned HTTP {resp.status_code}.")
        msgs, trailers = unframe(resp.content)
        code = resp.headers.get("grpc-status") or trailers.get("grpc-status") or "0"
        if code not in ("", "0"):
            message = unquote(resp.headers.get("grpc-message") or trailers.get("grpc-message") or "")
            name = GRPC_CODES.get(int(code) if code.isdigit() else -1, f"code {code}")
            raise IntegrationError(f"The Starlink {what} refused the request: {name}" + (f" ({message})" if message else ""))
        if not msgs:
            raise IntegrationError(f"The Starlink {what} at {host} sent an empty answer. Is this a Starlink device?")
        try:
            out = decode(msgs[0])
        except ValueError as exc:
            raise IntegrationError(f"Could not read the Starlink {what}'s answer: {exc}") from None
        st = sub(out, 2)
        if st and (sint(st, 1) or 0) != 0:
            raise IntegrationError(f"The Starlink {what} reported an error: {text(st, 2) or sint(st, 1)}")
        return out

    # -------------------------------------------------------------- sync
    def collect(self) -> list[Record]:
        resp = self.call(self.dish, field_bytes(REQ_GET_STATUS))
        if not has(resp, RESP_DISH_STATUS):
            if has(resp, RESP_WIFI_STATUS):
                raise IntegrationError("That address is a Starlink router, not the dish. Put 192.168.100.1 in Dish "
                                       "address and the router's address in Starlink router address.")
            raise IntegrationError("The dish answered without a status. Its firmware may be too new or too old for VisCon1.")
        dish = parse_dish_status(sub(resp, RESP_DISH_STATUS))
        hist = None
        try:
            hist = summarise_history(sub(self.call(self.dish, field_bytes(REQ_GET_HISTORY)), RESP_DISH_HISTORY))
        except IntegrationError as exc:
            self.errors.append(f"history: {exc}")
        router = None
        if self.router:
            try:
                r = self.call(self.router, field_bytes(REQ_GET_STATUS), "router")
                router = parse_router_status(sub(r, RESP_WIFI_STATUS)) if has(r, RESP_WIFI_STATUS) else None
                if router is None:
                    self.errors.append("router: the address answered but isn't a Starlink router")
            except IntegrationError as exc:
                self.errors.append(f"router: {exc}")

        dish_host = httpx.URL(self.dish).host
        warn_alerts = [a for a in dish["alerts"] if a["warn"]]
        status = "down" if not dish["online"] else ("warn" if warn_alerts else "up")
        sid = dish["id"] or dish_host
        records: list[Record] = [{
            "external_id": f"dish:{sid}", "hostname": "Starlink dish", "ip": dish_host, "type": "Satellite",
            "platform": " · ".join(x for x in (f"Starlink {dish['hardware']}" if dish["hardware"] else "Starlink dish",
                                               dish["software"]) if x),
            "status": status, "uptime_s": dish["uptime_s"], "serial": dish["id"], "detail": dish_detail(dish, hist),
            "cpu": None, "mem": None,
            "extra": {"starlink": "dish", "latency_ms": dish["latency_ms"], "drop_pct": dish["drop_pct"],
                      "obstructed_pct": dish["obstructed_pct"], "state": dish["state"]},
        }]
        if router:
            rhost = httpx.URL(self.router).host
            records.append({
                "external_id": f"router:{router['id'] or rhost}", "hostname": "Starlink router", "ip": rhost, "type": "Router",
                "platform": " · ".join(x for x in (f"Starlink router {router['hardware']}" if router["hardware"] else "Starlink router",
                                                   router["software"]) if x),
                "status": "up", "uptime_s": router["uptime_s"], "serial": router["serial"] or router["id"],
                "detail": f"{router['clients']} Wi-Fi client{'s' if router['clients'] != 1 else ''}"
                          + (f" · WAN {router['wan_ip']}" if router["wan_ip"] else ""),
                "cpu": None, "mem": None, "extra": {"starlink": "router"},
            })
        self.data = {"type": "starlink", "dish": dish, "history": hist, "router": router,
                     "router_configured": bool(self.router), "isp": str(self.config.get("isp_name") or "").strip(),
                     "address": dish_host, "collected": int(time.time())}
        return records

    def test(self) -> str:
        records = self.collect()
        d = (self.data or {}).get("dish") or {}
        bits = [f"Connected to {d.get('hardware') or 'the dish'}" + (f", firmware {d['software']}" if d.get("software") else ""),
                "online" if d.get("online") else f"offline ({d.get('outage_cause')})"]
        if len(records) > 1:
            bits.append("router answered")
        elif self.router:
            bits.append("router did not answer")
        return ". ".join(bits) + "."

    # -------------------------------------------------------------- control
    def action(self, name: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        act = ACTIONS.get(name)
        if act is None:
            raise IntegrationError(f"Unknown Starlink action {name!r}.")
        if not self.config.get("allow_control"):
            raise IntegrationError("Control actions are turned off for this integration. An admin can tick "
                                   "“Allow control actions” in its settings.")
        if name == "dish_reboot":
            self.call(self.dish, field_bytes(REQ_REBOOT), timeout=15)
            return {"message": "The dish is rebooting. Starlink internet is back in a few minutes."}
        if name == "dish_stow":
            self.call(self.dish, field_bytes(REQ_DISH_STOW), timeout=15)
            return {"message": "The dish is stowing. Starlink internet stops until you unstow it."}
        if name == "dish_unstow":
            self.call(self.dish, field_bytes(REQ_DISH_STOW, field_bool(1, True)), timeout=15)
            return {"message": "The dish is unstowing and will reconnect in a minute or two."}
        if not self.router:
            raise IntegrationError("No Starlink router address is set on this integration.")
        self.call(self.router, field_bytes(REQ_REBOOT), "router", timeout=15)
        return {"message": "The Starlink router is rebooting."}


def main(argv: list[str] | None = None) -> int:
    """``python -m linkwatch.integrations.starlink [address]``: check the poller can read the dish."""
    args = list(sys.argv[1:] if argv is None else argv)
    host = args[0] if args else DISH_DEFAULT
    client = Starlink({"host": host})
    try:
        client.collect()
    except IntegrationError as exc:
        print(f"Failed: {exc}")
        return 1
    finally:
        client.close()
    d = client.data["dish"]
    h = client.data.get("history") or {}
    print(f"Dish {d['id']} ({d['hardware']}), firmware {d['software']}")
    print(f"State: {d['state']}, latency {d['latency_ms']} ms, drops {d['drop_pct']}%, obstructed {d['obstructed_pct']}%")
    print(f"Down {fmt_bps(d['down_bps'])}, up {fmt_bps(d['up_bps'])}")
    if h:
        print(f"Last {h['seconds']} s: {h['drop_pct']}% drops, {h['outage_s']} s offline, average {h['latency_ms']} ms")
    print("Alerts: " + (", ".join(a["label"] for a in d["alerts"]) or "none"))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
