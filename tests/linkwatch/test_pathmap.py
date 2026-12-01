"""Path map: geo-IP lookups (city database file, online fallback), placing hops, the map data and the pages."""
import gzip
import io
import time
from pathlib import Path

import httpx
import pytest
import respx

from linkwatch.server import geoip, georules, pathmap, paths
from linkwatch.server.db import Database, get_setting, set_setting
from linkwatch.server.ingest import ingest_batch
from linkwatch.server.models import AsnInfo, GeoInfo, PathProbe, Poller, utcnow

MMDB = Path(__file__).with_name("test-city.mmdb")     # 8.8.8.0/24 Mountain View, 1.1.1.0/24 Ashburn, 165.225.80.0/24 Chicago


class Cfg:
    def __init__(self, tmp_path):
        self.database_url = f"sqlite:///{tmp_path}/t.db"
        self.geoip_dir = str(tmp_path / "geo")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(geoip, "_backoff_until", 0.0)
    db = Database(f"sqlite:///{tmp_path}/t.db")
    db.init()
    return db, Cfg(tmp_path)


def test_record_parsing():
    rec = {"city": {"names": {"en": "Frankfurt am Main", "de": "Frankfurt"}}, "subdivisions": [{"names": {"en": "Hesse"}}],
           "country": {"iso_code": "DE"}, "location": {"latitude": 50.1155, "longitude": 8.6842}}
    assert geoip.from_record(rec) == {"city": "Frankfurt am Main", "region": "Hesse", "country": "DE", "lat": 50.1155, "lon": 8.6842}
    assert geoip.from_record({"country": {"iso_code": "US"}}) is None           # no coordinates, nothing to draw
    assert geoip.from_record(None) is None


def test_upload_checks_and_installs_the_file(env):
    db, cfg = env
    with db.session() as s:
        with pytest.raises(ValueError, match="MaxMind DB"):
            geoip.install_upload(s, cfg, io.BytesIO(b"not a database at all"), "junk.mmdb")
        assert not geoip.file_path(cfg).exists()
        info = geoip.install_upload(s, cfg, io.BytesIO(gzip.compress(MMDB.read_bytes())), "dbip-city-lite.mmdb.gz")
        assert info["source"] == "upload" and "City" in info["type"]
        st = geoip.file_status(s, cfg)
        assert st["readable"] and st["present"] and st["online"] and st["built_on"]
        found = geoip.locate(s, cfg, ["8.8.8.8", "192.168.1.1", "165.225.80.10"], budget=0)
    assert found["8.8.8.8"]["city"] == "Mountain View" and found["8.8.8.8"]["src"] == "file"
    assert found["165.225.80.10"]["city"] == "Chicago" and "192.168.1.1" not in found
    with db.session() as s:
        geoip.remove_file(s, cfg)
        assert not geoip.file_path(cfg).exists() and geoip.locate(s, cfg, ["8.8.8.8"], budget=0) == {}


@respx.mock
def test_download_dbip_falls_back_to_last_month(env):
    db, cfg = env
    month = utcnow().strftime("%Y-%m")
    respx.get(geoip.DBIP_URL.format(month=month)).mock(return_value=httpx.Response(404))
    last = respx.get(url__regex=r"https://download\.db-ip\.com/free/dbip-city-lite-\d{4}-\d{2}\.mmdb\.gz").mock(
        return_value=httpx.Response(200, content=gzip.compress(MMDB.read_bytes())))
    with db.session() as s:
        info = geoip.download_dbip(s, cfg)
        assert info["source"] == "dbip" and info["name"].startswith("DB-IP City Lite") and last.called
        assert '"dbip"' in get_setting(s, geoip.INFO_SETTING)


@respx.mock
def test_online_lookup_is_cached_and_can_be_turned_off(env):
    db, cfg = env
    route = respx.get(geoip.RIPESTAT).mock(return_value=httpx.Response(200, json={"data": {"located_resources": [
        {"resource": "62.115.0.0/16", "locations": [
            {"country": "SE", "city": "", "latitude": 59.3, "longitude": 18.0, "covered_percentage": 20},
            {"country": "US", "city": "Ashburn", "latitude": 39.04, "longitude": -77.49, "covered_percentage": 80}]}]}}))
    with db.session() as s:
        got = geoip.locate(s, cfg, ["62.115.44.9", "10.0.0.1"])
        assert got["62.115.44.9"] == {"city": "Ashburn", "region": None, "country": "US", "lat": 39.04, "lon": -77.49, "src": "online"}
    with db.session() as s:
        assert geoip.locate(s, cfg, ["62.115.44.9"])["62.115.44.9"]["city"] == "Ashburn"
    assert route.call_count == 1                                    # the second time came from the cache
    with db.session() as s:
        set_setting(s, geoip.ONLINE_SETTING, "off")
        assert geoip.locate(s, cfg, ["4.69.0.7"]) == {}
    assert route.call_count == 1


def test_offline_online_lookups_back_off(env, monkeypatch):
    db, cfg = env
    calls = []

    def boom(ip, timeout=4.0):
        calls.append(ip)
        raise httpx.ConnectError("offline")
    monkeypatch.setattr(geoip, "fetch_online", boom)
    with db.session() as s:
        assert geoip.locate(s, cfg, ["62.115.44.9", "4.69.0.7", "1.1.1.1"]) == {}
    assert len(calls) == 1


def test_locate_path_places_private_and_silent_hops():
    hops = [{"ip": "192.168.1.1"}, {"ip": None}, {"ip": "62.115.44.9"}, {"ip": "10.9.9.9"}, {"ip": "1.1.1.1"}]
    geo = {"62.115.44.9": {"city": "Ashburn", "country": "US", "lat": 39.0, "lon": -77.5, "src": "online"},
           "1.1.1.1": {"city": "Sydney", "country": "AU", "lat": -33.9, "lon": 151.2, "src": "file"}}
    chi = {"city": "Chicago", "country": "US", "lat": 41.9, "lon": -87.6}
    got = pathmap.locate_path(hops, geo, chi)
    assert [p["city"] for p, _ in got] == ["Chicago", "Chicago", "Ashburn", "Ashburn", "Sydney"]
    assert [how for _, how in got] == ["poller", "poller", "geo-online", "previous", "geo-file"]
    unplaced_poller = pathmap.locate_path(hops, geo, None)
    assert [p["city"] for p, _ in unplaced_poller][:2] == ["Ashburn", "Ashburn"] and unplaced_poller[0][1] == "next"


def test_anycast_and_override_rules():
    rules, bad = georules.parse("203.0.113.7 = 39.04, -77.49, Ashburn, us\n198.51.100.0/24 = anycast My CDN  # edge\n"
                                "1.0.0.0/24 = geoip\n\nnot a rule\n10.0.0.1 = 95, 0\n")
    assert bad == ["not a rule", "10.0.0.1 = 95, 0"]
    assert rules[0] == {"cidr": "203.0.113.7/32", "kind": "place", "lat": 39.04, "lon": -77.49, "city": "Ashburn", "country": "US"}
    assert georules.parse(georules.text(rules))[0] == rules
    c = georules.classify
    assert c("1.1.1.1", []) == {"kind": "anycast", "name": "Cloudflare"}
    assert c("8.8.8.8", [])["name"] == "Google Public DNS" and c("2620:fe::fe", [])["name"] == "Quad9"
    assert c("8.8.9.9", []) is None and c("165.225.80.10", [], 22616) is None   # regular Zscaler edges are unicast
    assert c("185.46.212.88", [])["name"].startswith("Zscaler")
    assert c("104.21.3.4", rules)["kind"] == "anycast" and c("172.69.1.1", [], 13335)["name"] == "Cloudflare"
    assert c("1.0.0.1", rules) is None                                         # = geoip turns the built-in off
    assert c("198.51.100.9", rules) == {"kind": "anycast", "name": "My CDN"}
    assert c("203.0.113.7", rules)["place"]["city"] == "Ashburn" and c("203.0.113.8", rules) is None
    assert c("1.1.1.1", [{"cidr": "1.1.1.1/32", "kind": "place", "lat": 41.9, "lon": -87.6, "city": "Chicago", "country": "US"}])["kind"] == "place"


def test_locate_path_anycast_and_overrides():
    hops = [{"ip": "192.168.1.1"}, {"ip": "62.115.44.9"}, {"ip": "203.0.113.7"}, {"ip": "1.1.1.1"}]
    geo = {"62.115.44.9": {"city": "Ashburn", "country": "US", "lat": 39.0, "lon": -77.5, "src": "file"},
           "1.1.1.1": {"city": "Brisbane", "country": "AU", "lat": -27.5, "lon": 153.0, "src": "file"},
           "203.0.113.7": {"city": "Tokyo", "country": "JP", "lat": 35.7, "lon": 139.7, "src": "file"}}
    rules = {"1.1.1.1": {"kind": "anycast", "name": "Cloudflare"},
             "203.0.113.7": {"kind": "place", "place": {"city": "Newark", "region": None, "country": "US", "lat": 40.7, "lon": -74.2}}}
    chi = {"city": "Chicago", "country": "US", "lat": 41.9, "lon": -87.6}
    got = pathmap.locate_path(hops, geo, chi, rules)
    assert [p["city"] for p, _ in got] == ["Chicago", "Ashburn", "Newark", "Newark"]
    assert [how for _, how in got] == ["poller", "geo-file", "override", "anycast"]
    only_anycast = pathmap.locate_path([{"ip": "192.168.1.1"}, {"ip": "1.1.1.1"}], geo, chi, rules)
    assert only_anycast[1] == (chi, "anycast")                                  # never Brisbane
    unplaced = pathmap.locate_path([{"ip": "1.1.1.1"}, {"ip": "62.115.44.9"}], geo, None, rules)
    assert unplaced[0][0]["city"] == "Ashburn" and unplaced[0][1] == "anycast"


def _hop(n, ip, avg, loss=0.0):
    return {"n": n, "ip": ip, "loss": loss if ip else 100.0, "sent": 10, "last": avg, "avg": avg, "best": avg, "worst": avg,
            "stdev": 0.4 if ip else None, "jitter": 0.3 if ip else None}


def _item(probe_id, hops):
    return {"kind": "probe", "probe_id": probe_id, "ts": time.time() - 30, "ok": True, "error": None, "hops": hops}


def test_map_data_and_pages(logged_in, app, monkeypatch):
    monkeypatch.setattr(paths, "fetch_asn", lambda ip, timeout=4.0: {"asn": None, "holder": None, "prefix": None})
    monkeypatch.setattr(geoip, "fetch_online", lambda ip, timeout=4.0: None)
    lw = app.state.lw
    now = utcnow()
    with lw.db.session() as s:
        s.add(Poller(id=1, name="hq", key_hash="x", features=["mtr"], last_seen=now, last_ip="73.12.140.9"))
        s.add(Poller(id=2, name="london", key_hash="y", features=["mtr"], last_seen=now))
        s.add(PathProbe(id=5, name="Cloudflare", target="1.1.1.1", protocol="icmp", count=10, interval_s=300, poller_ids=[1, 2]))
        s.add(PathProbe(id=6, name="M365", target="outlook.office365.com", protocol="icmp", count=10, interval_s=300, poller_ids=[1]))
        for ip, asn, holder in (("62.115.44.9", 1299, "TWELVE99 - Arelion Sweden AB, SE"), ("1.1.1.1", 13335, "CLOUDFLARENET - Cloudflare, Inc., US"),
                                ("165.225.80.10", 22616, "ZSCALER-INC - Zscaler, Inc., US"), ("52.96.166.130", 8075, "MICROSOFT - Microsoft Corporation, US"),
                                ("73.12.140.9", 7922, "COMCAST-7922 - Comcast Cable Communications, LLC, US")):
            s.add(AsnInfo(ip=ip, asn=asn, holder=holder, prefix=None, fetched_at=now))
        for ip, city, lat, lon in (("62.115.44.9", "Ashburn", 39.04, -77.49), ("1.1.1.1", "Ashburn", 39.04, -77.49),
                                   ("165.225.80.10", "Chicago", 41.88, -87.63), ("73.12.140.9", "Chicago", 41.88, -87.63)):
            s.add(GeoInfo(ip=ip, city=city, country="US", lat=lat, lon=lon, fetched_at=now))
    with lw.db.session() as s:
        ingest_batch(s, 1, {"type": "results", "batch_id": "b1", "partial": True, "items": [
            _item(5, [_hop(1, "192.168.10.1", 0.6), _hop(2, None, None), _hop(3, "62.115.44.9", 17.5, 10.0), _hop(4, "1.1.1.1", 18.8)]),
            _item(6, [_hop(1, "192.168.10.1", 0.6), _hop(2, "165.225.80.10", 11.2), _hop(3, "52.96.166.130", 13.4)])]})
    data = logged_in.get("/ui/pathmap").json()
    assert [p["name"] for p in data["pollers"]] == ["hq", "london"]
    hq = data["pollers"][0]
    assert hq["place"]["city"] == "Chicago" and hq["online"]
    assert data["pollers"][1]["place"] is None                       # never connected from a public address, no runs yet
    by = {p["key"]: p for p in data["probes"]}
    cf = by["5:1"]
    assert cf["status"] == "up" and cf["avg"] == 18.8
    assert [h["place"]["city"] if h["place"] else None for h in cf["hops"]] == ["Chicago", "Chicago", "Ashburn", "Ashburn"]
    assert [h["how"] for h in cf["hops"]] == ["poller", "poller", "geo-online", "anycast"]   # 1.1.1.1 sits with hop 3
    assert cf["hops"][3]["anycast"]["name"] == "Cloudflare" and cf["hops"][3]["anycast"]["registered"]["city"] == "Ashburn"
    assert cf["hops"][2]["anycast"] is None
    assert cf["hops"][2]["net"] == {"key": "AS1299", "asn": 1299, "name": "Arelion Sweden AB", "prefix": None}
    assert cf["hops"][2]["health"] == "limited" and cf["hops"][1]["health"] == "none"
    assert by["5:2"]["hops"] == [] and by["5:2"]["status"] == "unknown"
    m365 = by["6:1"]
    assert m365["overlays"] and m365["overlays"][0]["tag"].startswith("Zscaler") and m365["overlays"][0]["from"] == 1
    assert m365["hops"][2]["place"]["city"] == "Chicago" and m365["hops"][2]["how"] == "previous"   # not in the database
    assert data["geo"]["online"] and not data["geo"]["file"]
    only = logged_in.get("/ui/pathmap?poller=2").json()
    assert [p["key"] for p in only["probes"]] == ["5:2"]
    r = logged_in.get("/probes/map")
    assert r.status_code == 200 and 'id="pathmap"' in r.text and "/static/pathmap.js" in r.text and "Topology" in r.text
    assert "Path map" in logged_in.get("/probes").text
    assert logged_in.get("/static/world.json").json()["land"]


def test_map_page_without_probes(logged_in):
    r = logged_in.get("/probes/map")
    assert r.status_code == 200 and "No path probes yet" in r.text


def test_geoip_settings(logged_in, app, tmp_path):
    lw = app.state.lw
    r = logged_in.get("/settings")
    assert r.status_code == 200 and 'id="geoip"' in r.text and "Download DB-IP City Lite" in r.text
    r = logged_in.post("/settings/geoip/upload", files={"file": ("junk.mmdb", b"nope", "application/octet-stream")}, follow_redirects=False)
    assert r.status_code == 303 and not geoip.file_path(lw.config).exists()
    r = logged_in.post("/settings/geoip/upload", files={"file": ("city.mmdb", MMDB.read_bytes(), "application/octet-stream")}, follow_redirects=False)
    assert r.status_code == 303 and geoip.file_path(lw.config).exists()
    assert "DBIP-City-Lite" in logged_in.get("/settings").text
    logged_in.post("/settings/geoip", data={"auto": "on"}, follow_redirects=False)
    with lw.db.session() as s:
        assert not geoip.online_enabled(s) and get_setting(s, geoip.AUTO_SETTING) == "on"
    logged_in.post("/settings/geoip/remove", follow_redirects=False)
    assert not geoip.file_path(lw.config).exists()
    assert 'id="geo_rules"' in logged_in.get("/settings").text
    logged_in.post("/settings/geoip/rules", data={"rules": "garbage line"}, follow_redirects=False)
    with lw.db.session() as s:
        assert georules.load(s) == []
    logged_in.post("/settings/geoip/rules", data={"rules": "1.1.1.1 = 41.88, -87.63, Chicago, US"}, follow_redirects=False)
    with lw.db.session() as s:
        assert georules.load(s)[0]["city"] == "Chicago"
    assert "1.1.1.1/32 = 41.88, -87.63, Chicago, US" in logged_in.get("/settings").text
