"""Overlay (tunnel) detection on path probes: the poller's path MTU check, the detection rules and the page."""
import asyncio
import struct
import time

from linkwatch.poller import mtr, pmtu
from linkwatch.server import overlays, paths
from linkwatch.server.db import Database
from linkwatch.server.ingest import ingest_batch
from linkwatch.server.models import AsnInfo, Device, Integration, PathProbe, PathResult, Poller, Port, utcnow


def hop(n, ip, avg=None, best=None, loss=0.0):
    return {"n": n, "ip": ip, "loss": loss if ip else 100.0, "sent": 10, "last": avg, "avg": avg,
            "best": best if best is not None else avg, "worst": avg, "stdev": 0.1 if ip else None, "jitter": 0.2 if ip else None}


def asn(ip, number, holder):
    return AsnInfo(ip=ip, asn=number, holder=holder, prefix=None, fetched_at=utcnow())


ZS = asn("165.225.80.10", 22616, "ZSCALER-INC - Zscaler, Inc., US")
GOOG = asn("8.8.8.8", 15169, "GOOGLE - Google LLC, US")
ISP = asn("62.115.44.9", 64500, "TRANSIT-NET - Transit Example Ltd, GB")
CACHE = {a.ip: a for a in (ZS, GOOG, ISP)}


# ------------------------------------------------------------------ MTU guesses
def test_mtu_guess_table():
    assert overlays.mtu_guess(1500) is None and overlays.mtu_guess(9000) is None
    assert overlays.mtu_guess(1476)["kind"] == "gre" and overlays.mtu_guess(1476)["exact"]
    assert overlays.mtu_guess(1438)["kind"] == "ipsec" and not overlays.mtu_guess(1438)["exact"]
    assert overlays.mtu_guess(1420)["tag"] == "WireGuard/IPsec"
    assert overlays.mtu_guess(1400)["tag"] == "IPsec/GRE"
    assert overlays.mtu_guess(1492)["kind"] == "pppoe"
    assert overlays.mtu_guess(1280)["kind"] == "tls"
    assert overlays.mtu_guess(1350)["tag"] == "Stacked tunnel"


def test_iface_kind_names():
    k = overlays.iface_kind
    assert [k(n) for n in ("ipsec1", "vti0", "tunnel.1", "st0.1")] == ["ipsec"] * 4
    assert [k(n) for n in ("gre0", "tun0", "wg0", "tun_wg0", "ovpnc1", "vtun0", "Tunnel10", "gif0", "zcctun0")] == \
        ["gre", "gre", "wireguard", "wireguard", "tls", "tls", "tunnel", "ipip", "tls"]
    assert k("eth0") is None and k("igb0") is None and k("ethernet1/1") is None and k("tunnel") is None


# ------------------------------------------------------------------ detection rules
def test_private_hop_straight_into_zscaler_with_mtu_cut():
    hops = [hop(1, "192.168.1.1", 0.5), hop(2, "165.225.80.10", 9.0), hop(3, "62.115.44.9", 11.0), hop(4, "8.8.8.8", 12.0)]
    ov = overlays.detect(hops, CACHE, {"pmtu": 1400, "if_mtu": 1500, "at": "192.168.1.1", "confirmed": True}, [])
    [f] = ov["findings"]
    assert (f["kind"], f["confidence"], f["from_n"], f["to_n"]) == ("sse", "likely", 1, 2)
    assert f["tag"] == "Zscaler tunnel · IPsec/GRE" and f["sources"] == ["sse", "mtu"]
    assert "no ISP hops in between" in f["evidence"][0] and "reported by hop 1 (192.168.1.1)" in f["evidence"][1]
    assert ov["mtu"]["guess"]["overhead"] == 100 and ov["summary"] == ""


def test_target_inside_sse_is_not_an_overlay():
    hops = [hop(1, "192.168.1.1", 0.5), hop(2, "62.115.44.9", 5.0), hop(3, "165.225.80.10", 9.0)]
    ov = overlays.detect(hops, CACHE, {"pmtu": 1500, "if_mtu": 1500, "confirmed": True}, [])
    assert ov["findings"] == [] and ov["summary"].startswith("No overlay seen: full 1500-byte packets")


def test_sse_after_isp_hops_is_only_possible():
    hops = [hop(1, "192.168.1.1", 0.5), hop(2, "62.115.44.9", 5.0), hop(3, "165.225.80.10", 9.0), hop(4, "8.8.8.8", 12.0)]
    [f] = overlays.detect(hops, CACHE, None, [])["findings"]
    assert f["confidence"] == "possible" and f["tag"] == "via Zscaler"


def test_private_latency_jump_and_gre_mtu_make_a_likely_gre_tunnel():
    hops = [hop(1, "10.0.0.1", 0.4), hop(2, "10.20.0.1", 24.0, 22.0), hop(3, "10.20.5.9", 24.5)]
    ov = overlays.detect(hops, {}, {"pmtu": 1476, "if_mtu": 1500, "at": "10.0.0.1", "confirmed": True}, [])
    [f] = ov["findings"]
    assert (f["kind"], f["confidence"], f["from_n"], f["to_n"], f["tag"]) == ("gre", "likely", 1, 2, "GRE")
    assert f["sources"] == ["mtu", "latency"]
    # the latency pattern alone is only "possible"
    [g] = overlays.detect(hops, {}, None, [])["findings"]
    assert (g["kind"], g["confidence"]) == ("vpn", "possible")


def test_tunnel_interface_on_a_polled_device_is_confirmed(tmp_path):
    db = Database(f"sqlite:///{tmp_path}/t.db")
    db.init()
    with db.session() as s:
        d = Device(id=1, hostname="branch-fw", ip="10.0.0.1",
                   extra={"ip_addrs": [{"ip": "10.255.0.1", "prefix": 30, "ifindex": 9},
                                       {"ip": "10.0.0.1", "prefix": 24, "ifindex": 1}]})
        s.add(d)
        s.add(Port(device_id=1, ifindex=9, name="ipsec1", alias="To HQ"))
        s.add(Port(device_id=1, ifindex=1, name="igb1", alias="LAN"))
        s.add(Integration(id=7, kind="zscaler", name="ZS", config_enc="x",
                          data={"zia": {"tunnels": [{"source_ip": "203.0.113.5", "inside": "172.17.6.240", "primary": "AMS"}]}}))
    with db.session() as s:
        idx = overlays.tunnel_index(s)
    assert {(str(t["net"]), t["kind"]) for t in idx} == {("10.255.0.0/30", "ipsec"), ("172.17.6.240/29", "gre")}
    hops = [hop(1, "10.0.0.1", 0.4), hop(2, "10.255.0.2", 18.0), hop(3, "10.50.0.10", 18.6)]
    [f] = overlays.detect(hops, {}, {"pmtu": 1438, "if_mtu": 1500, "at": "10.0.0.1", "confirmed": True}, idx)["findings"]
    assert (f["kind"], f["confidence"], f["from_n"], f["to_n"], f["tag"]) == ("ipsec", "confirmed", 1, 2, "IPsec")
    assert "branch-fw interface ipsec1 (To HQ)" in f["evidence"][0] and f["sources"] == ["interface", "mtu", "latency"]
    hops = [hop(1, "192.168.1.1", 0.4), hop(2, "172.17.6.241", 6.0), hop(3, "8.8.8.8", 9.0)]
    [f] = overlays.detect(hops, {}, None, idx)["findings"]
    assert f["tag"] == "Zscaler GRE" and f["confidence"] == "confirmed"


def test_poller_routes_through_wireguard_and_local_mtu():
    hops = [hop(1, "10.8.0.1", 20.0), hop(2, "8.8.8.8", 25.0)]
    mtu = {"pmtu": 1420, "if_mtu": 1420, "at": None, "confirmed": True, "route": {"dev": "wg0", "mtu": 1420, "type": "wireguard"}}
    [f] = overlays.detect(hops, {}, mtu, [])["findings"]
    assert (f["kind"], f["confidence"], f["from_n"], f["to_n"]) == ("wireguard", "confirmed", 0, 1)
    assert "out of wg0" in f["evidence"][0] and "own interface wg0" in f["evidence"][1]


def test_pppoe_is_informational_and_unplaced_mtu_is_listed():
    hops = [hop(1, "192.168.1.1", 0.5), hop(2, "62.115.44.9", 8.0), hop(3, "8.8.8.8", 10.0)]
    [f] = overlays.detect(hops, CACHE, {"pmtu": 1492, "if_mtu": 1500, "at": "100.64.0.1", "confirmed": True}, [])["findings"]
    assert f["informational"] and f["from_n"] is None and "isn't on the trace" in f["evidence"][0]
    ov = overlays.detect(hops, CACHE, {"pmtu": 1438, "if_mtu": 1500, "at": None, "confirmed": True, "silent_drop": True}, [])
    [f] = ov["findings"]
    assert f["kind"] == "ipsec" and f["from_n"] is None and "dropped without" in f["evidence"][0]
    assert "wasn't measured" in overlays.detect(hops, CACHE, None, [])["summary"]


def test_diagram_draws_tubes():
    hops = [hop(1, "192.168.1.1", 0.5), hop(2, None), hop(3, "165.225.80.10", 9.0), hop(4, "8.8.8.8", 12.0)]
    found = overlays.detect(hops, CACHE, None, [])["findings"]
    d = paths.diagram(hops, CACHE, "hq", "8.8.8.8", found)
    [t] = d["tubes"]
    assert (t["x1"], t["x2"], t["label"]) == (230, 530, "Zscaler tunnel?")


# ------------------------------------------------------------------ poller side
def test_route_lookup_and_offender(tmp_path):
    table = tmp_path / "route"
    table.write_text("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
                     "eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n"
                     "wg0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\n")
    assert pmtu._route_v4("10.1.2.3", str(table)) == "wg0" and pmtu._route_v4("8.8.8.8", str(table)) == "eth0"
    sys_net = tmp_path / "net"
    (sys_net / "wg0").mkdir(parents=True)
    (sys_net / "wg0" / "mtu").write_text("1420\n")
    (sys_net / "wg0" / "type").write_text("65534\n")
    (sys_net / "wg0" / "uevent").write_text("DEVTYPE=wireguard\nINTERFACE=wg0\n")
    import linkwatch.poller.pmtu as m
    orig = m._route_v4
    m._route_v4 = lambda ip: "wg0"
    try:
        assert pmtu.route("10.1.2.3", str(sys_net)) == {"dev": "wg0", "mtu": 1420, "type": "wireguard"}
    finally:
        m._route_v4 = orig
    ee = struct.pack("=IBBBBII", 90, 2, 3, 4, 0, 1400, 0) + struct.pack("=HH4s8x", 2, 0, bytes([192, 168, 1, 1]))
    assert pmtu._offender(ee, False) == "192.168.1.1"


def test_measure_loopback_reaches_target():
    r = pmtu.measure("127.0.0.1", 1500)
    assert r["confirmed"] and r["pmtu"] == 1500 and r["at"] is None and not r["silent_drop"]


def test_trace_adds_mtu_even_when_mtr_fails(monkeypatch):
    async def fake_check(target):
        return {"ip": "1.1.1.1", "pmtu": 1400, "if_mtu": 1500, "at": "192.168.1.1", "confirmed": True, "route": None}
    monkeypatch.setattr(mtr.pmtu, "check", fake_check)
    monkeypatch.setattr(mtr, "available", lambda: True)
    monkeypatch.setattr(mtr.shutil, "which", lambda name: "/bin/false")
    item = asyncio.run(mtr.trace({"id": 1, "target": "1.1.1.1", "count": 1}))
    assert item["ok"] is False and item["mtu"]["pmtu"] == 1400


# ------------------------------------------------------------------ ingest and page
def test_ingest_cleans_mtu_and_page_shows_overlays(logged_in, app, monkeypatch):
    holders = {"165.225.80.10": (22616, "ZSCALER-INC - Zscaler, Inc., US"), "8.8.8.8": (15169, "GOOGLE - Google LLC, US")}
    monkeypatch.setattr(paths, "fetch_asn", lambda ip, timeout=4.0: {"asn": holders.get(ip, (None,))[0],
                                                                      "holder": holders.get(ip, (None, None))[1], "prefix": None})
    monkeypatch.setattr(paths, "_backoff_until", 0.0)
    lw = app.state.lw
    with lw.db.session() as s:
        s.add(Poller(id=1, name="hq", key_hash="x", features=["mtr", "pmtu"]))
        s.add(PathProbe(id=9, name="Google DNS", target="8.8.8.8", protocol="icmp", count=10, interval_s=300, poller_ids=[1]))
    hops = [hop(1, "192.168.1.1", 0.5), hop(2, "165.225.80.10", 9.0), hop(3, "8.8.8.8", 12.0)]
    item = {"kind": "probe", "probe_id": 9, "ts": time.time() - 30, "ok": True, "error": None, "hops": hops,
            "mtu": {"ip": "8.8.8.8", "pmtu": 1400, "if_mtu": 1500, "at": "192.168.1.1", "confirmed": True, "silent_drop": False,
                    "route": {"dev": "eth0;rm", "mtu": 1500, "type": "ether"}, "junk": "x" * 5000}}
    with lw.db.session() as s:
        ingest_batch(s, 1, {"type": "results", "batch_id": "b1", "partial": True, "items": [item]})
    with lw.db.session() as s:
        r = s.query(PathResult).one()
        assert r.pmtu == 1400 and r.mtu["route"]["dev"] == "eth0rm" and "junk" not in r.mtu
    page = logged_in.get("/probes/9").text
    assert "Overlays and tunnels" in page and "Zscaler tunnel · IPsec/GRE" in page and 'class="tube tb-likely"' in page
    assert "1400<small> bytes</small>" in page and "100 bytes of headers" in page
    listing = logged_in.get("/probes").text
    assert 'class="ovtag ov-likely"' in listing
