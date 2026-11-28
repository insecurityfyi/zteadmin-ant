"""Scheduled speed tests: librespeed-cli on the poller, scheduling and data caps, ingest with ISP labels, pages, widget."""
import asyncio
import json
import time

import pytest
from sqlalchemy import select

from linkwatch.poller import speedtest as pst
from linkwatch.server import isp as ispmod
from linkwatch.server import speedtest
from linkwatch.server.db import Database, set_setting
from linkwatch.server.ingest import ingest_batch
from linkwatch.server.models import Event, Poller, SpeedTest, utcnow

LIBRESPEED_JSON = json.dumps([{
    "timestamp": "2026-11-28T03:00:00Z", "server": {"name": "Atlanta, United States (Example)", "url": "https://speed.example.net/backend"},
    "client": {"ip": "98.97.10.20", "hostname": "", "city": "", "region": "", "country": "US", "loc": "",
               "org": "AS14593 Space Exploration Technologies Corporation", "postal": "", "timezone": ""},
    "bytes_sent": 40_000_000, "bytes_received": 360_000_000, "ping": 41.2, "jitter": 6.3, "upload": 18.4, "download": 212.75,
    "share": ""}])


ASNS = {"98.97.10.20": (14593, "SPACEX-STARLINK - SpaceX Services, Inc., US"),
        "165.225.0.10": (22616, "ZSCALER-SJC - Zscaler, Inc., US"),
        "203.0.113.8": (64500, "EXAMPLE-NET - Example Ltd, US"),
        "24.96.1.10": (20115, "CHARTER-20115 - Charter Communications, US"),
        "174.0.2.30": (64501, "BRIGHTSPEED-AS - Brightspeed, US")}


@pytest.fixture(autouse=True)
def fake_asn(monkeypatch):
    """No real RIPEstat lookups in tests."""
    from linkwatch.server import paths
    calls = []

    def fake(ip, timeout=4.0):
        calls.append(ip)
        asn, holder = ASNS.get(ip, (None, None))
        return {"asn": asn, "holder": holder, "prefix": None}
    monkeypatch.setattr(paths, "fetch_asn", fake)
    monkeypatch.setattr(paths, "_backoff_until", 0.0)
    return calls


# ------------------------------------------------------------------ poller
def test_command_and_parse(monkeypatch):
    monkeypatch.setattr(pst.shutil, "which", lambda b: f"/usr/local/bin/{b}")
    cmd = pst.command({}, {"key": "default", "duration": 10})
    assert cmd[:2] == ["/usr/local/bin/librespeed-cli", "--json"] and "--no-icmp" in cmd and "--share" not in cmd
    assert cmd[cmd.index("--duration") + 1] == "10" and "--source" not in cmd
    cmd = pst.command({"server_ids": [42, "7"], "server_json": "https://speed.example.com/servers.json"},
                      {"source": "192.168.20.5", "duration": 99, "no_upload": True})
    assert cmd[cmd.index("--source") + 1] == "192.168.20.5" and "--ipv4" in cmd and cmd[cmd.index("--duration") + 1] == "30"
    assert cmd.count("--server") == 2 and "--no-upload" in cmd and "--server-json" in cmd
    with pytest.raises(ValueError):
        pst.command({}, {"source": "eth0; rm -rf /"})
    with pytest.raises(ValueError):
        pst.command({"server_json": "file:///etc/passwd"}, {})
    got = pst.parse(LIBRESPEED_JSON)
    assert got["download_mbps"] == 212.75 and got["upload_mbps"] == 18.4 and got["public_ip"] == "98.97.10.20"
    assert got["bytes_sent"] + got["bytes_received"] == 400_000_000 and got["server"]["url"].startswith("https://")


def test_run_uses_icmp_burst_for_latency(monkeypatch):
    monkeypatch.setattr(pst, "available", lambda: True)

    class Proc:
        returncode = 0

        async def communicate(self):
            return LIBRESPEED_JSON.encode(), b""

    async def fake_exec(*cmd, **kw):
        return Proc()

    async def fake_icmp(host, source, count=20):
        assert host == "speed.example.net"
        return {"loss_pct": 5.0, "rtt_ms": 38.0, "jitter_ms": 4.5}
    monkeypatch.setattr(pst.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(pst, "icmp", fake_icmp)
    item = asyncio.run(pst.run({}, {"key": "default"}, "manual"))
    assert item["ok"] and item["kind"] == "speedtest" and item["trigger"] == "manual"
    assert (item["ping_ms"], item["jitter_ms"], item["loss_pct"], item["latency_from"]) == (38.0, 4.5, 5.0, "icmp")

    async def no_icmp(host, source, count=20):
        return None
    monkeypatch.setattr(pst, "icmp", no_icmp)
    item = asyncio.run(pst.run({}, {"key": "default"}))
    assert (item["ping_ms"], item["jitter_ms"], item["loss_pct"], item["latency_from"]) == (41.2, 6.3, None, "http")


def test_schedule_and_caps():
    rnd = lambda a, b: b          # noqa: E731 - always the top of the range
    now = 1_000_000.0
    assert pst.next_due(None, 6, 20, now, rnd) == now + 900           # first run: within 15 minutes
    assert pst.next_due(now - 3600, 6, 20, now, rnd) == now - 3600 + 6 * 3600 + 1200
    assert pst.next_due(now - 10 * 3600, 6, 0, now, rnd) == now + 60  # overdue: soon, not now
    assert pst.runnable({"blocked": True, "blocked_reason": "cap"}, None) == "cap"
    assert pst.runnable({"budget_bytes": 100}, 500).startswith("Skipped")
    assert pst.runnable({"budget_bytes": 1000}, 500) is None and pst.runnable({}, None) is None


def test_poller_runs_lanes_in_turn_and_keeps_schedule(tmp_path, monkeypatch):
    from linkwatch.poller.main import Poller as P
    p = P("http://x", tmp_path)
    ran = []

    async def fake_run(cfg, lane, trigger="schedule"):
        ran.append((lane["key"], trigger))
        return {"kind": "speedtest", "ok": True, "download_mbps": 100.0, "upload_mbps": 10.0, "bytes_sent": 10, "bytes_received": 90,
                "lane": {"key": lane["key"]}, "trigger": trigger}
    monkeypatch.setattr(pst, "run", fake_run)
    cfg = {"enabled": True, "interval_h": 6, "jitter_min": 0, "lanes": [
        {"key": "default"}, {"key": "192.168.30.5", "source": "192.168.30.5", "blocked": True, "blocked_reason": "cap"}]}
    p.set_speedtest(cfg)
    assert p.st_due is not None and p.st_due - time.time() <= 900
    due = p.st_due
    p.set_speedtest(dict(cfg))
    assert p.st_due == due                                    # same schedule: not moved
    asyncio.run(p.run_speedtests("schedule"))
    assert ran == [("default", "schedule")]                   # the capped lane was skipped
    state = json.loads((tmp_path / "speedtest.json").read_text())
    assert state["last_bytes"] == {"default": 100} and abs(state["last_run"] - time.time()) < 5
    assert abs(p.st_due - (state["last_run"] + 6 * 3600)) < 61
    batches = p.spool.pending()
    assert len(batches) == 1 and batches[0]["items"][0]["kind"] == "speedtest"
    asyncio.run(p.run_speedtests("manual", {"192.168.30.5"}))  # Run now on a capped lane reports why
    item = p.spool.pending()[-1]["items"][0]
    assert item["skipped"] and item["error"] == "cap"
    p2 = P("http://x", tmp_path)                               # after a restart, the next run comes from the saved time
    p2.set_speedtest(cfg)
    assert p2.st_due > time.time() + 5 * 3600
    p.set_speedtest({"enabled": False})
    assert p.st_due is None
    assert "speedtest" in P("http://x", tmp_path).features() or not pst.available()


# ------------------------------------------------------------------ server
def make_db(tmp_path):
    db = Database(f"sqlite:///{tmp_path}/t.db")
    db.init()
    with db.session() as s:
        s.add(Poller(id=1, name="hq", key_hash="x", features=["speedtest"]))
    return db


def result(ts, ip="98.97.10.20", org="AS14593 Space Exploration Technologies Corporation", lane="default", down=200.0, used=400_000_000):
    return {"kind": "speedtest", "ts": ts, "ok": True, "trigger": "schedule", "lane": {"key": lane, "source": None},
            "download_mbps": down, "upload_mbps": 20.0, "ping_ms": 35.0, "jitter_ms": 4.0, "loss_pct": 0.0, "latency_from": "icmp",
            "public_ip": ip, "org": org, "server": {"name": "Atlanta", "url": "https://speed.example.net/"},
            "bytes_sent": used // 10, "bytes_received": used - used // 10}


def batch(*items):
    return {"type": "results", "batch_id": f"{time.time_ns()}", "partial": True, "items": list(items)}


def test_read_form():
    cfg, problems = speedtest.read_form({"enabled": "on", "interval_h": "4", "jitter_min": "30", "server_ids": "42, 7",
                                         "lane0_source": "default", "lane0_duration": "10", "lane1_source": "192.168.30.5",
                                         "lane1_isp": "Starlink Satellite", "lane1_cap_gb": "50", "lane1_duration": "5",
                                         "lane1_no_upload": "on"})
    assert not problems
    assert cfg["enabled"] and cfg["interval_h"] == 4 and cfg["jitter_min"] == 30 and cfg["server_ids"] == [42, 7]
    assert cfg["lanes"] == [{"source": "", "isp": "", "duration": 10, "cap_gb": None, "no_upload": False, "off": False},
                            {"source": "192.168.30.5", "isp": "Starlink Satellite", "duration": 5, "cap_gb": 50.0, "no_upload": True,
                             "off": False}]
    assert cfg["cycle"] == "all"
    _, problems = speedtest.read_form({"interval_h": "5", "server_ids": "abc", "server_json": "ftp://x", "lane1_source": "eth0; rm -rf",
                                       "lane2_source": "", "lane2_isp": "Spectrum", "lane2_cap_gb": "-1"})
    assert len(problems) == 4      # bad server id, bad URL, bad source, bad cap


def test_ingest_labels_by_isp_and_enforces_cap(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {"24.0.0.9": "Spectrum Business"})
    with db.session() as s:
        s.get(Poller, 1).speedtest = {"enabled": True, "interval_h": 6, "lanes": [
            {"source": "", "isp": ""}, {"source": "192.168.30.5", "isp": "", "cap_gb": 0.5}]}
        ispmod.set_ranges(s, [{"cidr": "203.0.113.0/24", "isp": "Brightspeed Fiber"}])
    now = time.time()
    with db.session() as s:
        ingest_batch(s, 1, batch(result(now - 300, ip="203.0.113.8", org="AS1 Somebody"),          # range wins
                                 result(now - 200, ip="24.0.0.9", org="AS20115 Charter"),            # map
                                 result(now - 100, lane="192.168.30.5")))                            # network (AS): Starlink
    with db.session() as s:
        rows = s.scalars(select(SpeedTest).order_by(SpeedTest.ts)).all()
        assert [(r.isp, r.isp_source) for r in rows] == [("Brightspeed Fiber", "range"), ("Spectrum Business", "map"),
                                                         ("Starlink", "network")]
        assert rows[2].bytes_used == 400_000_000 and rows[2].lane == "192.168.30.5"
        cfg = speedtest.poller_config(s, s.get(Poller, 1))
        assert cfg["lanes"][1]["budget_bytes"] == 100_000_000 and not cfg["lanes"][1].get("blocked")
        ingest_batch(s, 1, batch(result(now - 50, lane="192.168.30.5")))
        cfg = speedtest.poller_config(s, s.get(Poller, 1))
        assert cfg["lanes"][1]["blocked"] and cfg["lanes"][1]["budget_bytes"] == 0 and not cfg["lanes"][0].get("blocked")
        assert any("paused until next month" in e.message for e in s.scalars(select(Event)))
        summary = speedtest.isp_summary(s)
        assert [g["isp"] for g in summary] == ["Brightspeed Fiber", "Spectrum Business", "Starlink"]
        assert summary[2]["n"] == 2 and summary[2]["key"] == "isp_starlink"
        data = speedtest.series(s, "download", "7d")
        assert set(data) == {"ts", "isp_brightspeed_fiber", "isp_spectrum_business", "isp_starlink"} and len(data["ts"]) == 4
        assert data["isp_starlink"] == [None, None, 200.0, 200.0]


def test_typed_isp_wins_and_failed_tests_are_kept(tmp_path):
    db = make_db(tmp_path)
    with db.session() as s:
        s.get(Poller, 1).speedtest = {"lanes": [{"source": "", "isp": "Brightspeed Fiber"}]}
        ingest_batch(s, 1, batch(result(time.time()), {"kind": "speedtest", "ts": time.time(), "ok": False,
                                                       "error": "no servers answered", "lane": {"key": "default"}}))
        rows = s.scalars(select(SpeedTest).order_by(SpeedTest.id)).all()
        assert rows[0].isp == "Brightspeed Fiber" and rows[0].isp_source == "manual"
        assert not rows[1].ok and rows[1].error == "no servers answered"


# ------------------------------------------------------------------ pages and widget
def test_pages_settings_run_now_and_widget(logged_in, app, monkeypatch):
    lw = app.state.lw
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {})
    with lw.db.session() as s:
        s.add(Poller(id=1, name="hq", key_hash="x", features=["speedtest"]))
        s.add(Poller(id=2, name="old", key_hash="y", features=["mtr"], last_seen=utcnow()))
    r = logged_in.get("/speedtests")
    assert r.status_code == 200 and "No speed test results yet" in r.text and "can't run speed tests yet" in r.text
    assert lw.hub.build_config(1)["speedtest"]["enabled"] is False
    r = logged_in.post("/speedtests/1/settings", data={"enabled": "on", "interval_h": "6", "jitter_min": "20",
                                                       "lane0_source": "default", "lane1_source": "192.168.30.5",
                                                       "lane1_isp": "Starlink Satellite", "lane1_cap_gb": "50"},
                       follow_redirects=False)
    assert r.status_code == 303
    cfg = lw.hub.build_config(1)["speedtest"]
    assert cfg["enabled"] and [ln["key"] for ln in cfg["lanes"]] == ["default", "192.168.30.5"]
    assert cfg["lanes"][1]["budget_bytes"] == 50_000_000_000
    logged_in.get("/speedtests")                                # shows (and clears) the "saved" message
    r = logged_in.post("/speedtests/1/settings", data={"lane0_source": "not an ip!"}, follow_redirects=True)
    assert "source must be an IP address" in r.text
    r = logged_in.post("/speedtests/run", data={"next": "https://evil.example/"}, follow_redirects=False)
    assert r.headers["location"] == "/speedtests"
    logged_in.get("/speedtests")
    r = logged_in.post("/speedtests/run", data={}, follow_redirects=True)
    assert "hq is not connected right now" in r.text and "old can&#39;t run speed tests yet" in r.text
    sent = []
    monkeypatch.setattr(lw.hub, "send_soon", lambda pid, msg: sent.append((pid, msg)) or True)
    r = logged_in.post("/speedtests/run", data={"poller_id": "1", "lane": "192.168.30.5", "next": "/"}, follow_redirects=False)
    assert r.headers["location"] == "/" and sent == [(1, {"type": "speedtest_now", "lane": "192.168.30.5"})]

    with lw.db.session() as s:
        ingest_batch(s, 1, batch(result(time.time() - 3600, lane="192.168.30.5"), result(time.time() - 60, ip="203.0.113.8",
                                                                                          org="AS1234 Brightspeed")))
    r = logged_in.get("/speedtests")
    assert r.status_code == 200 and "Starlink Satellite" in r.text and "Brightspeed" in r.text
    assert "of 50.0 GB" in r.text and "~400 MB a test" in r.text
    data = logged_in.get("/ui/metrics/speedtest?metric=upload&range=30d").json()
    assert data["isp_starlink_satellite"] == [20.0, None] and data["isp_brightspeed"] == [None, 20.0]

    layout = [{"type": "speedtest", "w": 6, "opts": {"metric": "latency"}}]
    assert logged_in.post("/account/dashboard", json={"layout": layout}).json()["widgets"] == 1
    r = logged_in.get("/")
    assert r.status_code == 200 and "Speed tests by ISP" in r.text and "Starlink Satellite" in r.text
    assert "/ui/metrics/speedtest?metric=latency" in r.text and "This widget couldn" not in r.text
    r = logged_in.get("/?edit=1")
    assert r.status_code == 200 and 'name="poller_id"' in r.text


# ------------------------------------------------------------------ provider labels from the address's network
def test_provider_from_network_labels_and_relabel(tmp_path, monkeypatch, fake_asn):
    db = make_db(tmp_path)
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {})
    now = time.time()
    with db.session() as s:            # the server reported no owner: the network lookup names the provider
        ingest_batch(s, 1, batch(result(now - 300, ip="165.225.0.10", org=None), result(now - 200, ip="98.97.10.20", org=None),
                                 result(now - 100, ip="192.0.2.50", org=None)))
        rows = s.scalars(select(SpeedTest).order_by(SpeedTest.ts)).all()
        assert [(r.isp, r.isp_source, r.asn) for r in rows] == [("Zscaler", "network", 22616), ("Starlink", "network", 14593),
                                                                (speedtest.UNKNOWN, "", None)]
        assert {u["ip"] for u in speedtest.unlabelled(s)} == {"165.225.0.10", "98.97.10.20", "192.0.2.50"}
        ranges, asns, bad = speedtest.parse_labels("AS14593 = Starlink Satellite\n192.0.2.0/24 = Brightspeed Fiber\nnonsense")
        assert ranges == [{"cidr": "192.0.2.0/24", "isp": "Brightspeed Fiber"}] and asns == [{"asn": 14593, "isp": "Starlink Satellite"}]
        assert bad == ["nonsense"]
        speedtest.save_labels(s, ranges, asns)
        assert speedtest.relabel(s, only_unknown=False) == 2
        rows = s.scalars(select(SpeedTest).order_by(SpeedTest.ts)).all()
        assert [(r.isp, r.isp_source) for r in rows] == [("Zscaler", "network"), ("Starlink Satellite", "asn"),
                                                         ("Brightspeed Fiber", "range")]
        assert speedtest.labels_text(s) == "192.0.2.0/24 = Brightspeed Fiber\nAS14593 = Starlink Satellite"
        assert [u["ip"] for u in speedtest.unlabelled(s)] == ["165.225.0.10"]
    assert fake_asn.count("98.97.10.20") == 1          # cached after the first lookup


def test_old_unknown_results_are_retried(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {})
    with db.session() as s:            # stored before network lookups existed
        s.add(SpeedTest(poller_id=1, ts=utcnow(), ok=True, lane="default", public_ip="165.225.0.10", isp=speedtest.UNKNOWN))
    with db.session() as s:
        assert speedtest.relabel(s) == 1
        assert s.scalar(select(SpeedTest)).isp == "Zscaler"


def test_poller_finds_public_ip_when_server_omits_it(monkeypatch):
    monkeypatch.setattr(pst, "available", lambda: True)
    report = json.loads(LIBRESPEED_JSON)
    report[0]["client"] = {}

    class Proc:
        returncode = 0

        async def communicate(self):
            return json.dumps(report).encode(), b""

    async def fake_exec(*cmd, **kw):
        return Proc()

    async def fake_ip(source, url=pst.TRACE_URL):
        return "165.225.0.10"

    async def no_icmp(host, source, count=20):
        return None
    monkeypatch.setattr(pst.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(pst, "public_ip", fake_ip)
    monkeypatch.setattr(pst, "icmp", no_icmp)
    item = asyncio.run(pst.run({}, {"key": "default"}))
    assert item["ok"] and item["public_ip"] == "165.225.0.10"


def test_label_pages(logged_in, app, monkeypatch):
    lw = app.state.lw
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {})
    with lw.db.session() as s:
        s.add(Poller(id=1, name="hq", key_hash="x", features=["speedtest"]))
    with lw.db.session() as s:
        ingest_batch(s, 1, batch(result(time.time() - 60, ip="165.225.0.10", org=None)))
    r = logged_in.get("/speedtests")
    assert r.status_code == 200 and "Provider labels" in r.text and "AS22616" in r.text and "Zscaler" in r.text
    r = logged_in.post("/speedtests/labels/add", data={"target": "AS22616", "isp": "Zscaler ZIA"}, follow_redirects=True)
    assert "1 result relabelled" in r.text
    with lw.db.session() as s:
        assert s.scalar(select(SpeedTest)).isp == "Zscaler ZIA"
    r = logged_in.post("/speedtests/labels/add", data={"target": "165.225.0.10", "isp": "ZIA SJC"}, follow_redirects=True)
    with lw.db.session() as s:
        assert s.scalar(select(SpeedTest)).isp == "ZIA SJC" and ispmod.ranges(s) == [{"cidr": "165.225.0.10/32", "isp": "ZIA SJC"}]
    r = logged_in.post("/speedtests/labels", data={"labels": "bogus line"}, follow_redirects=True)
    assert "bogus line" in r.text
    r = logged_in.post("/speedtests/labels", data={"labels": "AS22616 = Zscaler"}, follow_redirects=True)
    assert "1 result relabelled" in r.text
    assert logged_in.post("/speedtests/relabel", follow_redirects=True).status_code == 200


# ------------------------------------------------------------------ one poller, one VLAN per ISP
def test_vlan_lanes_rotation_pause_and_source_of_truth(tmp_path, monkeypatch):
    monkeypatch.setattr(pst.shutil, "which", lambda b: f"/usr/bin/{b}")
    cmd = pst.command({}, {"source": "ens192.20"})
    assert cmd[cmd.index("--interface") + 1] == "ens192.20" and "--source" not in cmd
    cfg, problems = speedtest.read_form({"enabled": "on", "interval_h": "6", "cycle": "rotate",
                                         "lane0_source": "ens192.10", "lane0_isp": "Brightspeed Fiber",
                                         "lane1_source": "ens192.20", "lane1_isp": "Spectrum Business",
                                         "lane2_source": "ens192.30", "lane2_isp": "Starlink Satellite", "lane2_cap_gb": "50",
                                         "lane3_source": "ens192.40", "lane3_isp": "Zscaler", "lane3_off": "on"})
    assert not problems and cfg["cycle"] == "rotate" and [ln["source"] for ln in cfg["lanes"]] == \
        ["ens192.10", "ens192.20", "ens192.30", "ens192.40"] and cfg["lanes"][3]["off"]
    _, problems = speedtest.read_form({"lane0_source": "ens192.10", "lane0_off": "on"})
    assert problems and "paused" in problems[0]
    db = make_db(tmp_path)
    with db.session() as s:
        s.add(Poller(id=2, name="other", key_hash="z"))
        s.get(Poller, 1).speedtest = cfg
        pc = speedtest.poller_config(s, s.get(Poller, 1))
        assert pc["cycle"] == "rotate" and [ln["key"] for ln in pc["lanes"]] == ["ens192.10", "ens192.20", "ens192.30"]
        assert pst.step_hours(pc) == 2.0
        assert speedtest.effective_poller(s, None) is None
        set_setting(s, speedtest.SOURCE_SETTING, "1")
        assert speedtest.effective_poller(s, None) == 1 and speedtest.effective_poller(s, 0) is None
        assert speedtest.effective_poller(s, 2) == 2


def test_poller_rotates_one_lane_per_run(tmp_path, monkeypatch):
    from linkwatch.poller.main import Poller as P
    p = P("http://x", tmp_path)
    ran = []

    async def fake_run(cfg, lane, trigger="schedule"):
        ran.append(lane["key"])
        return {"kind": "speedtest", "ok": True, "download_mbps": 1.0, "lane": {"key": lane["key"]}}
    monkeypatch.setattr(pst, "run", fake_run)
    p.set_speedtest({"enabled": True, "interval_h": 6, "jitter_min": 0, "cycle": "rotate",
                     "lanes": [{"key": "ens192.10"}, {"key": "ens192.20"}, {"key": "ens192.30"}]})
    for _ in range(4):
        asyncio.run(p.run_speedtests("schedule"))
    assert ran == ["ens192.10", "ens192.20", "ens192.30", "ens192.10"]
    assert abs(p.st_due - time.time() - 2 * 3600) < 120          # 6 hours shared by 3 lanes
    asyncio.run(p.run_speedtests("manual"))                       # Run now still tests every lane
    assert ran[-3:] == ["ens192.10", "ens192.20", "ens192.30"]


def test_source_of_truth_page(logged_in, app, monkeypatch):
    lw = app.state.lw
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {})
    with lw.db.session() as s:
        s.add(Poller(id=1, name="isp-probe", key_hash="x", features=["speedtest"]))
        s.add(Poller(id=2, name="branch", key_hash="y", features=["speedtest"]))
    with lw.db.session() as s:
        ingest_batch(s, 1, batch(result(time.time() - 60, ip="98.97.10.20")))
        ingest_batch(s, 2, batch(result(time.time() - 30, ip="165.225.0.10")))
    assert set(logged_in.get("/ui/metrics/speedtest").json()) == {"ts", "isp_starlink", "isp_zscaler"}
    r = logged_in.post("/speedtests/source", data={"poller_id": "1"}, follow_redirects=True)
    assert "isp-probe is now the source of truth" in r.text and "(source of truth)" in r.text
    assert set(logged_in.get("/ui/metrics/speedtest").json()) == {"ts", "isp_starlink"}
    assert set(logged_in.get("/ui/metrics/speedtest?poller=0").json()) == {"ts", "isp_starlink", "isp_zscaler"}
    r = logged_in.get("/speedtests")
    cards = r.text.split('id="labels"')[0].split("<h1>Speed tests</h1>")[1]
    assert "Starlink" in cards and "Zscaler" not in cards       # the ISP cards show only the source's results
    layout = [{"type": "speedtest", "w": 6}]
    logged_in.post("/account/dashboard", json={"layout": layout})
    r = logged_in.get("/")
    assert "Starlink" in r.text and "poller=1" in r.text


# ------------------------------------------------------------------ interfaces picked in the UI
def test_poller_lists_and_detects_interfaces(tmp_path, monkeypatch):
    names = ["lo", "eth0", "Starlink", "Brightspeed", "veth1a2b", "podman0", "ifb0"]
    monkeypatch.setattr(pst.socket, "if_nameindex", lambda: list(enumerate(names, 1)))
    addrs = {"eth0": "192.168.10.5", "Starlink": "192.168.30.5", "Brightspeed": "192.168.20.5"}
    monkeypatch.setattr(pst, "_ipv4", lambda n: addrs.get(n))
    for n in names:
        (tmp_path / n).mkdir()
        (tmp_path / n / "operstate").write_text("down\n" if n == "Brightspeed" else "up\n")
    found = pst.interfaces(str(tmp_path))
    assert [i["name"] for i in found] == ["Brightspeed", "Starlink", "eth0"]
    assert found[0] == {"name": "Brightspeed", "ipv4": "192.168.20.5", "up": False}
    asked = []

    async def fake_ip(source, url=pst.TRACE_URL):
        asked.append(source)
        return {"eth0": "24.96.1.10", "Starlink": "98.97.10.20"}.get(source)
    monkeypatch.setattr(pst, "public_ip", fake_ip)
    got = {i["name"]: i["public_ip"] for i in asyncio.run(pst.detect(found))}
    assert got == {"Brightspeed": None, "Starlink": "98.97.10.20", "eth0": "24.96.1.10"}
    assert sorted(asked) == ["Starlink", "eth0"]           # a down link isn't tried


def test_store_interfaces_names_each_isp(tmp_path, monkeypatch):
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {})
    db = make_db(tmp_path)
    report = [{"name": "eth0", "ipv4": "192.168.10.5", "up": True, "public_ip": "24.96.1.10"},
              {"name": "Starlink", "ipv4": "192.168.30.5", "up": True, "public_ip": "98.97.10.20"},
              {"name": "Brightspeed", "ipv4": "192.168.20.5", "up": True, "public_ip": "174.0.2.30"},
              {"name": "bad name; rm", "ipv4": "1.2.3.4"}, {"name": "eth9", "ipv4": "not an ip"}]
    with db.session() as s:
        rows = speedtest.store_interfaces(s, s.get(Poller, 1), report, probed=True)
        assert {r["name"]: r["isp"] for r in rows} == {"eth0": "Spectrum", "Starlink": "Starlink",
                                                        "Brightspeed": "Brightspeed", "eth9": None}
    with db.session() as s:          # reconnect: a plain report keeps the detection while the address is the same
        p = s.get(Poller, 1)
        speedtest.store_interfaces(s, p, [{"name": "eth0", "ipv4": "192.168.10.5", "up": True},
                                          {"name": "Starlink", "ipv4": "192.168.31.5", "up": True}], probed=False)
        assert {i["name"]: i.get("isp") for i in p.interfaces["list"]} == {"eth0": "Spectrum", "Starlink": None}
        assert p.interfaces["probed_at"]
    cfg = speedtest.lanes_from_interfaces(
        {**speedtest.DEFAULTS, "lanes": [{"source": "Starlink", "isp": "", "duration": 5, "cap_gb": 100.0, "no_upload": True, "off": True}]},
        [("eth0", "Spectrum Business"), ("Starlink", "Starlink Satellite")])
    assert cfg["cycle"] == "rotate"
    assert [(ln["source"], ln["isp"]) for ln in cfg["lanes"]] == [("eth0", "Spectrum Business"), ("Starlink", "Starlink Satellite")]
    assert cfg["lanes"][1]["cap_gb"] == 100.0 and cfg["lanes"][1]["no_upload"] and not cfg["lanes"][1]["off"]


def test_pick_interfaces_page(logged_in, app, monkeypatch):
    lw = app.state.lw
    monkeypatch.setattr(speedtest, "map_isps", lambda s: {})
    with lw.db.session() as s:
        s.add(Poller(id=1, name="speedtest-poller", key_hash="x", features=["speedtest", "st_ifaces"]))
        s.add(Poller(id=2, name="old", key_hash="y", features=["speedtest"]))
    report = [{"name": "Brightspeed", "ipv4": "192.168.20.5", "up": True, "public_ip": "174.0.2.30"},
              {"name": "Starlink", "ipv4": "192.168.30.5", "up": True, "public_ip": "98.97.10.20"},
              {"name": "eth0", "ipv4": "192.168.10.5", "up": True, "public_ip": "24.96.1.10"}]
    assert lw.hub._interfaces(1, [{k: v for k, v in i.items() if k != "public_ip"} for i in report], False)

    async def fake_detect(pid, timeout=25.0):
        return {"interfaces": lw.hub._interfaces(pid, report, True)}
    monkeypatch.setattr(lw.hub, "detect_interfaces", fake_detect)
    r = logged_in.get("/speedtests")
    assert 'id="ifaces-1"' in r.text and "Update this poller to pick its lanes" in r.text
    r = logged_in.post("/speedtests/1/detect", follow_redirects=True)
    assert "Brightspeed = Brightspeed; Starlink = Starlink; eth0 = Spectrum" in r.text
    assert 'value="Spectrum"' in r.text and "AS20115" in r.text
    r = logged_in.post("/speedtests/1/interfaces", data={
        "use": ["eth0", "Starlink", "Brightspeed", "ghost"], "isp_eth0": "Spectrum", "isp_Starlink": "Starlink",
        "isp_Brightspeed": "Brightspeed", "isp_ghost": "x", "enable": "on", "source": "on"}, follow_redirects=True)
    assert "speedtest-poller now tests eth0 (Spectrum), Starlink (Starlink), Brightspeed (Brightspeed), taking turns" in r.text
    with lw.db.session() as s:
        cfg = speedtest.settings(s.get(Poller, 1))
        assert speedtest.source_poller(s) == 1
        conf = speedtest.poller_config(s, s.get(Poller, 1))
    assert cfg["enabled"] and cfg["cycle"] == "rotate"
    assert [(ln["source"], ln["isp"]) for ln in cfg["lanes"]] == [("eth0", "Spectrum"), ("Starlink", "Starlink"), ("Brightspeed", "Brightspeed")]
    assert [ln["key"] for ln in conf["lanes"]] == ["eth0", "Starlink", "Brightspeed"]
    r = logged_in.post("/speedtests/1/interfaces", data={}, follow_redirects=True)
    assert "Tick at least one interface" in r.text
    r = logged_in.post("/speedtests/2/detect", follow_redirects=True)
    assert "Update old first" in r.text
