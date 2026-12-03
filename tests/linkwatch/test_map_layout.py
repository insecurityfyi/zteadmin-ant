"""Saved, shared and lockable map layouts (maplayout.py and the /ui/map/layout endpoints)."""
from fastapi.testclient import TestClient

from linkwatch.server.models import Device, Event


def _viewer(app, logged_in):
    logged_in.post("/admin/users", data={"username": "noc", "password": "noc-password-123", "role": "viewer"})
    c = TestClient(app)
    assert c.post("/login", data={"username": "noc", "password": "noc-password-123"}, follow_redirects=False).status_code == 303
    return c


def _seed(app):
    with app.state.lw.db.session() as s:
        s.add(Device(hostname="sw1", ip="10.0.0.2", type="Switch", status="up"))


def test_map_data_carries_the_layout(logged_in, app):
    _seed(app)
    for path, m in (("/ui/map", "net"), ("/ui/map/l2", "l2"), ("/ui/map/l3", "l3")):
        lay = logged_in.get(path + "?site=HQ").json()["layout"]
        assert lay["map"] == m and lay["site"] == "HQ" and lay["pos"] == {} and lay["locked"] is False and lay["can_edit"] is True


def test_admin_saves_merges_and_replaces_positions(logged_in):
    r = logged_in.post("/ui/map/layout", json={"map": "net", "site": "", "pos": {"1": [10, 20], "isp:x": [5.6, -7]}})
    assert r.status_code == 200 and r.json()["pos"] == {"1": [10, 20], "isp:x": [6, -7]}
    r = logged_in.post("/ui/map/layout", json={"map": "net", "site": "", "pos": {"2": [1, 2], "bad": ["x", 1], "short": [1]}})
    assert r.json()["pos"] == {"1": [10, 20], "isp:x": [6, -7], "2": [1, 2]}
    r = logged_in.post("/ui/map/layout", json={"map": "net", "site": "", "pos": {"3": [0, 0]}, "replace": True})
    assert r.json()["pos"] == {"3": [0, 0]}
    # each site filter has its own layout
    assert logged_in.get("/ui/map?site=Branch").json()["layout"]["pos"] == {}
    assert logged_in.get("/ui/map").json()["layout"]["pos"] == {"3": [0, 0]}
    assert logged_in.post("/ui/map/layout", json={"map": "nope", "pos": {}}).status_code == 400


def test_labels_and_icons_on_the_network_map(logged_in):
    r = logged_in.post("/ui/map/layout", json={"map": "net", "labels": {"1": "  Core switch  "}, "icons": {"1": "Firewall", "2": "Toaster"}})
    j = r.json()
    assert j["labels"] == {"1": "Core switch"} and j["icons"] == {"1": "Firewall"}
    j = logged_in.post("/ui/map/layout", json={"map": "net", "labels": {"1": None}, "icons": {"1": ""}}).json()
    assert j["labels"] == {} and j["icons"] == {}
    # the layer maps keep positions only
    assert logged_in.post("/ui/map/layout", json={"map": "l2", "labels": {"v10": "x"}}).json()["labels"] == {}


def test_lock_freezes_the_layout_until_unlocked(logged_in, app):
    logged_in.post("/ui/map/layout", json={"map": "net", "pos": {"1": [1, 1]}})
    j = logged_in.post("/ui/map/layout/lock", json={"map": "net", "locked": True, "pos": {"1": [50, 60], "2": [70, 80]}}).json()
    assert j["locked"] and j["locked_by"] == "admin" and j["locked_at"] and j["pos"] == {"1": [50, 60], "2": [70, 80]}
    for path, body in (("/ui/map/layout", {"map": "net", "pos": {"1": [0, 0]}}), ("/ui/map/layout", {"map": "net", "labels": {"1": "x"}}),
                       ("/ui/map/layout", {"map": "net", "pos": {}, "replace": True}), ("/ui/map/layout/reset", {"map": "net"})):
        r = logged_in.post(path, json=body)
        assert r.status_code == 409 and "locked" in r.json()["detail"]
    # positions sent with a second lock don't sneak in either
    logged_in.post("/ui/map/layout/lock", json={"map": "net", "locked": True, "pos": {"1": [9, 9]}})
    assert logged_in.get("/ui/map").json()["layout"]["pos"]["1"] == [50, 60]
    j = logged_in.post("/ui/map/layout/lock", json={"map": "net", "locked": False}).json()
    assert not j["locked"] and j["locked_by"] is None
    assert logged_in.post("/ui/map/layout/reset", json={"map": "net"}).json()["pos"] == {}
    with app.state.lw.db.session() as s:
        msgs = [e.message for e in s.query(Event).all()]
    assert any("layout locked by admin" in m for m in msgs) and any("layout unlocked by admin" in m for m in msgs)


def test_viewers_see_the_layout_but_cannot_change_it(app, logged_in):
    logged_in.post("/ui/map/layout/lock", json={"map": "l3", "locked": True, "pos": {"s1": [1, 2]}})
    viewer = _viewer(app, logged_in)
    lay = viewer.get("/ui/map/l3").json()["layout"]
    assert lay["can_edit"] is False and lay["locked"] and lay["pos"] == {"s1": [1, 2]}
    for path in ("/ui/map/layout", "/ui/map/layout/lock", "/ui/map/layout/reset"):
        assert viewer.post(path, json={"map": "l3", "locked": False, "pos": {"s1": [0, 0]}}).status_code == 403
    assert logged_in.get("/ui/map/l3").json()["layout"]["locked"]


def test_map_page_loads_the_layout_script(logged_in):
    html = logged_in.get("/map").text
    assert "/static/maplayout.js" in html and 'id="map-actions"' in html
