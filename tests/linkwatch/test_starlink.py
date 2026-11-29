"""Starlink: the gRPC-Web client, the dish's status and history, actions, alerts, the map, speed tests and the page.

None of this has been run against a real dish; the messages follow the protobuf definitions the dish publishes over
gRPC reflection."""
import json
import struct

import httpx
import pytest
import respx
from sqlalchemy import select

from linkwatch.integrations import IntegrationError, build
from linkwatch.integrations import starlink as sl
from linkwatch.server import isp, speedtest
from linkwatch.server import starlink as server_sl
from linkwatch.server.alerts import Alerter
from linkwatch.server.dashboard import load_starlink
from linkwatch.server.db import set_setting
from linkwatch.server.gateway import RpcError
from linkwatch.server.ingest import ingest_integration, integration_series
from linkwatch.server.models import Alert, AuditEvent, Device, Integration, Poller, SpeedTest, utcnow

URL = "http://192.168.100.1:9201/SpaceX.API.Device.Device/Handle"
ROUTER_URL = "http://192.168.1.1:9001/SpaceX.API.Device.Device/Handle"
CFG = {"host": "192.168.100.1", "isp_name": "Starlink Satellite", "allow_control": True}


# ------------------------------------------------------------------ a tiny protobuf writer for the fake dish
def vi(n):
    return sl._varint(n)


def fv(num, n):                      # varint field
    return vi(num << 3) + vi(n)


def ff(num, x):                      # float field
    return vi((num << 3) | 5) + struct.pack("<f", x)


def fs(num, s):                      # string / bytes / message field
    b = s.encode() if isinstance(s, str) else s
    return vi((num << 3) | 2) + vi(len(b)) + b


def packed(num, xs):
    return fs(num, b"".join(struct.pack("<f", x) for x in xs))


def packed_bools(num, xs):
    return fs(num, b"".join(vi(1 if x else 0) for x in xs))


def dish_status(online=True, alerts=(), obstructed=0.031, stowed=False):
    info = fs(1, "ut01000000-00000000-00abcdef") + fs(2, "rev4_prod1") + fs(3, "2026.11.10.mr47000") + fs(4, "US")
    obst = ff(1, obstructed) + fv(5, 0) + ff(4, 3600.0) + ff(6, 2.5) + ff(7, 600.0)
    al = b"".join(fv(n, 1) for n in alerts)
    m = (fs(1, info) + fs(2, fv(1, 86400 * 3)) + ff(1002, 0.0) + ff(1003, 0.004 if online else 1.0)
         + ff(1007, 12_500_000.0) + ff(1008, 1_200_000.0) + fs(1004, obst) + fs(1005, al)
         + ff(1011, 12.5) + ff(1012, 64.0) + fs(1015, fv(1, 1) + fv(2, 11)) + fv(1016, 1000) + fv(1018, 1) + fv(1026, 1))
    if online:
        m += ff(1009, 31.5)
    else:
        m += fs(1014, fv(1, 6) + fv(2, 1_764_000_000_000_000_000))
    if stowed:
        m += fv(1010, 1)
    return fs(2004, m)


def dish_history(n=1000, size=900):
    drops = [0.0] * size
    lat = [30.0] * size
    drops[(n - 1) % size] = 1.0           # the newest second was lost
    drops[(n - 2) % size] = 0.5
    lat[(n - 3) % size] = 90.0
    obst = [False] * size
    obst[(n - 1) % size] = True
    return fs(2006, fv(1, n) + packed(1001, drops) + packed(1002, lat) + packed(1003, [5e6] * size)
              + packed(1004, [5e5] * size) + packed_bools(1007, obst))


def router_status():
    return fs(3004, fs(3, fs(1, "Router-0100000000000000000ABC") + fs(2, "v3") + fs(3, "2026.10.1"))
              + fs(4, fv(1, 7200)) + fs(2, b"") + fs(2, b"") + fs(1001, "SN123") + fs(1003, "100.64.1.2")
              + ff(1004, 0.0) + ff(1005, 28.0))


def reply(msg: bytes, status: int = 200, trailers: str = "grpc-status:0\r\n") -> httpx.Response:
    body = sl.frame(msg) + b"\x80" + struct.pack(">I", len(trailers)) + trailers.encode()
    return httpx.Response(status, content=body, headers={"content-type": "application/grpc-web+proto"})


class FakeDish:
    def __init__(self, **status):
        self.status = status
        self.sent: list[dict] = []

    def __call__(self, request: httpx.Request):
        body = request.content
        assert body[0] == 0 and struct.unpack(">I", body[1:5])[0] == len(body) - 5
        assert request.headers["content-type"] == "application/grpc-web+proto"
        req = sl.decode(body[5:])
        self.sent.append(req)
        if 1004 in req:
            return reply(dish_status(**self.status))
        if 1007 in req:
            return reply(dish_history())
        return reply(b"")


@pytest.fixture
def dish():
    with respx.mock:
        fake = FakeDish()
        respx.post(URL).mock(side_effect=fake)
        yield fake


# ------------------------------------------------------------------ the client
def test_protobuf_round_trip():
    msg = sl.field_bytes(1004) + fv(7, 300) + ff(8, 1.5) + fs(9, "hi") + fv(10, (1 << 64) - 5)
    m = sl.decode(msg)
    assert sl.has(m, 1004) and sl.uint(m, 7) == 300 and sl.f32(m, 8) == 1.5 and sl.text(m, 9) == "hi" and sl.sint(m, 10) == -5
    assert sl.field_bytes(1004) == b"\xe2\x3e\x00"         # get_status {}, the bytes every Starlink tool sends
    assert sl.address("192.168.100.1", None, 9201) == "http://192.168.100.1:9201"
    assert sl.address("", "192.168.100.1", 9201) == "http://192.168.100.1:9201"
    assert sl.address("http://10.0.0.5:9999/", None, 9201) == "http://10.0.0.5:9999"
    assert sl.address("", None, 9001) is None


def test_collect_reads_status_history_and_alerts():
    with respx.mock:
        fake = FakeDish(alerts=(3, 9, 40))           # thermal throttle (warn), heating (info), one we don't know yet
        respx.post(URL).mock(side_effect=fake)
        c = build("starlink", CFG)
        recs = c.collect()
    assert [r["external_id"] for r in recs] == ["dish:ut01000000-00000000-00abcdef"]
    r = recs[0]
    assert r["type"] == "Satellite" and r["ip"] == "192.168.100.1" and r["uptime_s"] == 86400 * 3
    assert r["platform"] == "Starlink rev4_prod1 · 2026.11.10.mr47000"
    assert r["status"] == "warn"                      # thermal throttling is worth a warning
    assert "Online" in r["detail"] and "Thermal throttling" in r["detail"] and "Heating" not in r["detail"]
    d = c.data["dish"]
    assert d["online"] and d["state"] == "Connected" and d["latency_ms"] == 31.5 and d["drop_pct"] == 0.4
    assert d["obstructed_pct"] == 3.1 and d["obstruction_interval_s"] == 600 and d["azimuth"] == 12.5
    assert d["eth_speed_mbps"] == 1000 and d["gps_sats"] == 11 and d["update_state"] == "Idle" and d["country"] == "US"
    assert [a["key"] for a in d["alerts"]] == ["thermal_throttle", "is_heating", "alert_40"] and d["unknown_alerts"] == [40]
    h = c.data["history"]
    assert h["seconds"] == 900 and h["outage_s"] == 1 and h["obstructed_s"] == 1
    assert h["drop_pct"] == pytest.approx(100 * 1.5 / 900, abs=0.01)
    assert h["latency_ms"] == pytest.approx((30 * 897 + 90) / 898, abs=0.1) and h["latency_max_ms"] == 90
    assert c.data["type"] == "starlink" and c.data["isp"] == "Starlink Satellite" and not c.errors
    assert [1004 in s for s in fake.sent] == [True, False] and 1007 in fake.sent[1]


def test_outage_and_stow_mark_the_dish_down():
    with respx.mock:
        respx.post(URL).mock(side_effect=FakeDish(online=False))
        c = build("starlink", CFG)
        r = c.collect()[0]
    assert r["status"] == "down" and r["detail"] == "Offline: Obstructed"
    assert c.data["dish"]["outage_since"] == 1_764_000_000
    with respx.mock:
        respx.post(URL).mock(side_effect=FakeDish(stowed=True))
        c = build("starlink", CFG)
        assert c.collect()[0]["detail"] == "Offline: Stowed"


def test_router_is_optional():
    with respx.mock:
        respx.post(URL).mock(side_effect=FakeDish())
        respx.post(ROUTER_URL).mock(return_value=reply(router_status()))
        c = build("starlink", {**CFG, "router_host": "192.168.1.1"})
        recs = c.collect()
    rt = recs[1]
    assert rt["type"] == "Router" and rt["serial"] == "SN123" and rt["detail"] == "2 Wi-Fi clients · WAN 100.64.1.2"
    assert c.data["router"]["software"] == "2026.10.1" and c.data["router"]["latency_ms"] == 28.0
    with respx.mock:                                   # a router that doesn't answer is a warning, not a failure
        respx.post(URL).mock(side_effect=FakeDish())
        respx.post(ROUTER_URL).mock(side_effect=httpx.ConnectError("no route"))
        c = build("starlink", {**CFG, "router_host": "192.168.1.1"})
        assert len(c.collect()) == 1 and c.errors[0].startswith("router: Could not reach the Starlink router")


def test_errors_are_plain():
    with respx.mock:
        respx.post(URL).mock(side_effect=httpx.ConnectTimeout("t"))
        with pytest.raises(IntegrationError, match="Could not reach the Starlink dish at 192.168.100.1.*route"):
            build("starlink", CFG).collect()
    with respx.mock:
        respx.post(URL).mock(return_value=reply(b"", trailers="grpc-status:7\r\ngrpc-message:Not%20allowed\r\n"))
        with pytest.raises(IntegrationError, match="permission denied \\(Not allowed\\)"):
            build("starlink", CFG).collect()
    with respx.mock:                                   # someone put the router's address in the dish field
        respx.post(URL).mock(return_value=reply(router_status()))
        with pytest.raises(IntegrationError, match="is a Starlink router, not the dish"):
            build("starlink", CFG).collect()
    with respx.mock:                                   # history failing still syncs the status
        respx.post(URL).mock(side_effect=lambda r: reply(dish_status()) if 1004 in sl.decode(r.content[5:])
                             else httpx.Response(200, headers={"grpc-status": "12"}))
        c = build("starlink", CFG)
        c.collect()
        assert c.data["history"] is None and "not supported by this firmware" in c.errors[0]


def test_actions_send_the_right_requests(dish):
    c = build("starlink", CFG)
    assert "rebooting" in c.action("dish_reboot")["message"]
    assert dish.sent[-1] == {1001: [(2, b"")]}
    c.action("dish_stow")
    assert dish.sent[-1] == {2002: [(2, b"")]}
    c.action("dish_unstow")
    assert sl.decode(dish.sent[-1][2002][0][1]) == {1: [(0, 1)]}
    with pytest.raises(IntegrationError, match="No Starlink router address"):
        c.action("router_reboot")
    with pytest.raises(IntegrationError, match="Unknown Starlink action"):
        c.action("factory_reset")
    n = len(dish.sent)
    with pytest.raises(IntegrationError, match="Control actions are turned off"):
        build("starlink", {**CFG, "allow_control": False}).action("dish_reboot")
    assert len(dish.sent) == n


def test_cli_check(dish, capsys):
    assert sl.main(["192.168.100.1"]) == 0
    out = capsys.readouterr().out
    assert "rev4_prod1" in out and "State: Connected, latency 31.5 ms" in out and "Down 12.5 Mbps" in out


# ------------------------------------------------------------------ the server
def _data(**status):
    with respx.mock:
        respx.post(URL).mock(side_effect=FakeDish(**status))
        c = build("starlink", CFG)
        recs = c.collect()
    return recs, c.data


def test_series_and_alerts(app):
    recs, data = _data(obstructed=0.05)
    points = dict((k, (a, b, c)) for k, a, b, c in integration_series(dict(data)))
    assert points["link"][0] == data["history"]["latency_ms"] and points["link"][2] == 5.0
    assert points["throughput"] == (12_500_000.0, 1_200_000.0, None) and points["online"][0] == 1.0
    state = app.state.lw
    with state.db.session() as s:
        integ = Integration(kind="starlink", name="Starlink", config_enc=state.vault.seal(CFG), poller_id=None)
        s.add(integ)
        s.flush()
        iid = integ.id
    for _ in range(3):                                # obstruction must hold for 3 polls
        with state.db.session() as s:
            integ = s.get(Integration, iid)
            ingest_integration(s, Alerter(s), integ, {"ok": True, "ts": 1_764_000_000.0, "records": recs, "data": data})
    with state.db.session() as s:
        keys = {a.rule_key for a in s.scalars(select(Alert).where(Alert.state == "open"))}
        assert "starlink_obstruction" in keys and "starlink_drops" not in keys and "starlink_latency" not in keys
        al = s.scalar(select(Alert).where(Alert.rule_key == "starlink_obstruction"))
        assert al.title == "Starlink obstructed: Starlink" and "5.0% (threshold 2%)" in al.detail
        dev = s.scalar(select(Device).where(Device.integration_id == iid))
        assert dev.hostname == "Starlink dish" and dev.status == "up" and al.device_id == dev.id
    recs, data = _data(online=False)
    with state.db.session() as s:                     # an outage: the dish is down, the quality alerts clear
        ingest_integration(s, Alerter(s), s.get(Integration, iid), {"ok": True, "ts": 1_764_000_300.0, "records": recs, "data": data})
    with state.db.session() as s:
        assert s.scalar(select(Alert).where(Alert.rule_key == "starlink_obstruction")).state == "resolved"
        dev = s.scalar(select(Device).where(Device.integration_id == iid))
        assert dev.status == "down" and dev.status_reason == "Offline: Obstructed"


def test_map_isp_box_and_speed_tests_show_the_dish(logged_in, app):
    _, data = _data()
    with app.state.lw.db.session() as s:
        s.add(Integration(kind="starlink", name="Starlink", config_enc="-", status="ok", data={**data, "ts": "2026-11-28T20:00:00Z"}))
        ui = Integration(kind="unifi", name="UniFi", config_enc="-", enabled=True)
        s.add(ui)
        s.flush()
        s.add(Device(hostname="gw", type="Router", source="unifi", integration_id=ui.id, external_id="gw", status="up"))
        ui.data = {"type": "unifi", "wans": [{"name": "WAN1", "device": "gw", "up": True, "ip": "100.79.1.2"},
                                             {"name": "WAN2", "device": "gw", "up": True, "ip": "203.0.113.5"}]}
        p = Poller(name="speed", key_hash="s" * 64)
        s.add(p)
        s.flush()
        set_setting(s, isp.RANGES_SETTING, json.dumps([{"cidr": "100.64.0.0/10", "isp": "Starlink Satellite"},
                                                       {"cidr": "203.0.113.0/24", "isp": "Brightspeed Fiber"}]))
        s.add(SpeedTest(poller_id=p.id, ts=utcnow(), ok=True, lane="ens192.30", isp="Starlink Satellite", download_mbps=180.0))
        s.add(SpeedTest(poller_id=p.id, ts=utcnow(), ok=True, lane="ens192.10", isp="Brightspeed Fiber", download_mbps=900.0))
    nodes = {n["id"]: n for n in logged_in.get("/ui/map").json()["nodes"]}
    star, bright = nodes["isp:starlink-satellite"], nodes["isp:brightspeed-fiber"]
    assert star["starlink"]["line"].startswith("32 ms · 0.") and star["href"].endswith("/overview")
    assert "obstructed 3.1%" in star["starlink"]["tip"] and "starlink" not in bright
    page = logged_in.get("/speedtests").text
    assert "Dish now</b></a>: Online" in page and page.count("Dish now") == 1
    with app.state.lw.db.session() as s:
        groups = {g["isp"]: g for g in speedtest.isp_summary(s)}
        assert groups["Starlink Satellite"]["starlink"]["status"] == "up" and groups["Brightspeed Fiber"]["starlink"] is None
        w = load_starlink(s, {})
        assert w["dishes"][0]["state"] == "Online" and w["chart"]
    # an outage turns the box red
    _, down = _data(online=False)
    with app.state.lw.db.session() as s:
        s.scalar(select(Integration).where(Integration.kind == "starlink")).data = {**down, "ts": "2026-11-28T20:05:00Z"}
    star = {n["id"]: n for n in logged_in.get("/ui/map").json()["nodes"]}["isp:starlink-satellite"]
    assert star["status"] == "down" and star["starlink"]["line"] == "Offline: Obstructed"


def test_isp_name_matching():
    assert server_sl._matches("Starlink Satellite", "Starlink Satellite")
    assert not server_sl._matches("Starlink", "Starlink Satellite")         # a name was set: it must match
    assert server_sl._matches("Starlink", "") and not server_sl._matches("Brightspeed", "")


@pytest.fixture
def box(app):
    state = app.state.lw
    _, data = _data()
    with state.db.session() as s:
        p = Poller(name="site-a", key_hash="k" * 64, features=["rpc"])
        s.add(p)
        s.flush()
        i = Integration(kind="starlink", name="Roof dish", poller_id=p.id, status="ok", config_enc=state.vault.seal(CFG),
                        data={**data, "ts": "2026-11-28T20:00:00Z"})
        s.add(i)
        s.flush()
        pid, iid = p.id, i.id
    state.hub.conns[pid] = object()
    calls = []

    def fake_call(poller_id, payload, timeout=60):
        calls.append(payload)
        if payload["action"] == "dish_stow":
            raise RpcError("The Starlink dish refused the request: permission denied")
        return {"message": f"{payload['action']} ok"}
    state.hub.call_sync = fake_call
    yield {"iid": iid, "pid": pid, "calls": calls}
    state.hub.conns.pop(pid, None)


def test_page_and_actions(app, logged_in, box):
    iid, calls = box["iid"], box["calls"]
    page = logged_in.get(f"/integrations/{iid}/overview").text
    assert ">Online</b>" in page and "32 ms" in page
    assert "Latency and drops" in page and "rev4_prod1" in page and "2026.11.10.mr47000" in page
    assert 'value="dish_reboot"' in page and 'data-confirm="typed" data-expect="Roof dish"' in page
    assert 'value="dish_stow"' in page and 'value="router_reboot"' not in page

    def post(**data):
        return logged_in.post(f"/integrations/{iid}/starlink/action", data=data, follow_redirects=False)
    post(action="dish_reboot", confirm="yes", confirm_text="wrong")          # must type the integration's name
    assert not calls
    r = post(action="dish_reboot", confirm="yes", confirm_text="Roof dish")
    assert r.headers["location"] == f"/integrations/{iid}/overview"
    assert calls[-1] == {"op": "integration_action", "integration_id": iid, "action": "dish_reboot", "params": {}, "refresh": True}
    post(action="dish_unstow")
    assert calls[-1]["action"] == "dish_unstow"
    post(action="dish_stow")                                                  # needs the dialog's confirmation
    assert calls[-1]["action"] == "dish_unstow"
    post(action="dish_stow", confirm="yes")
    post(action="router_reboot", confirm="yes", confirm_text="Roof dish")     # no router configured
    assert [c["action"] for c in calls] == ["dish_reboot", "dish_unstow", "dish_stow"]
    with app.state.lw.db.session() as s:
        acts = [(a.action, a.detail) for a in s.scalars(select(AuditEvent).where(AuditEvent.action.like("Starlink%")))]
    assert ("Starlink: reboot dish", "Roof dish: dish_reboot ok") in acts
    assert any(a == "Starlink stow dish failed" and "permission denied" in d for a, d in acts)

    logged_in.post("/admin/users", data={"username": "noc", "password": "noc-password-123", "role": "viewer"})
    from fastapi.testclient import TestClient
    viewer = TestClient(app)
    viewer.post("/login", data={"username": "noc", "password": "noc-password-123"})
    assert 'value="dish_reboot"' not in viewer.get(f"/integrations/{iid}/overview").text
    viewer.post(f"/integrations/{iid}/starlink/action", data={"action": "dish_unstow"})
    assert len(calls) == 3


def test_control_off_hides_buttons(app, logged_in, box):
    with app.state.lw.db.session() as s:
        s.get(Integration, box["iid"]).config_enc = app.state.lw.vault.seal({**CFG, "allow_control": False})
    page = logged_in.get(f"/integrations/{box['iid']}/overview").text
    assert "Allow control actions" in page and 'value="dish_reboot"' not in page
    logged_in.post(f"/integrations/{box['iid']}/starlink/action", data={"action": "dish_unstow"})
    assert not box["calls"]


def test_add_form_has_defaults(logged_in):
    page = logged_in.get("/integrations/new?kind=starlink").text
    assert 'value="192.168.100.1"' in page and 'value="Starlink Satellite"' in page and "Allow control actions" in page
