"""Poller groups: devices shared across pollers at a site, failover when one stops checking in, and failback."""
import asyncio
import time

from sqlalchemy import select

from linkwatch.server import groups
from linkwatch.server.ingest import ingest_batch
from linkwatch.server.models import Alert, Device, Event, Integration, Poller, PollerGroup


def _setup(app, n_pollers=3, n_devices=9, failover=90):
    lw = app.state.lw
    with lw.db.session() as s:
        g = PollerGroup(name="HQ", failover_s=failover)
        s.add(g)
        s.flush()
        ps = [Poller(name=f"hq.{i + 1}", key_hash=f"k{i}", group_id=g.id, integrations=["unifi"] if i else [])
              for i in range(n_pollers)]
        s.add_all(ps)
        s.flush()
        for i in range(n_devices):
            s.add(Device(hostname=f"sw{i}", ip=f"10.0.0.{i + 1}", group_id=g.id, poller_id=ps[0].id, extra={}))
        gid, pids = g.id, [p.id for p in ps]
    for pid in pids:
        lw.hub.conns[pid] = object()       # connected
    pushed = []
    lw.hub.push_config_soon = lambda pid, poll_now=None: pushed.append((pid, sorted(poll_now or [])))
    return lw, gid, pids, pushed


def _load(lw, gid):
    with lw.db.session() as s:
        out = {}
        for d in s.scalars(select(Device).where(Device.group_id == gid)):
            out[d.poller_id] = out.get(d.poller_id, 0) + 1
        return out


def _go_offline(lw, pid, ago=1000):
    lw.hub.conns.pop(pid, None)
    lw.hub.lost_at[pid] = time.monotonic() - ago


def _events(lw):
    with lw.db.session() as s:
        return [e.message for e in s.scalars(select(Event).where(Event.kind == "poller").order_by(Event.id))]


def _alert(lw, gid):
    with lw.db.session() as s:
        return s.scalar(select(Alert).where(Alert.ref == f"group:{gid}", Alert.state == "open"))


def test_devices_are_shared_evenly(app):
    lw, gid, pids, pushed = _setup(app)
    groups.check_groups(lw)
    assert _load(lw, gid) == {pids[0]: 3, pids[1]: 3, pids[2]: 3}
    # the members that took devices over poll them straight away
    assert {p for p, ids in pushed if ids} == {pids[1], pids[2]}
    assert any("to even out the load" in m for m in _events(lw))
    pushed.clear()
    groups.check_groups(lw)          # stable: nothing moves a second time
    assert pushed == []


def test_failover_and_failback(app):
    lw, gid, pids, pushed = _setup(app)
    groups.check_groups(lw)
    _go_offline(lw, pids[1], ago=30)          # inside the 90 s failover time: nothing moves yet
    groups.check_groups(lw)
    assert _load(lw, gid)[pids[1]] == 3 and _alert(lw, gid) is None

    _go_offline(lw, pids[1], ago=120)
    pushed.clear()
    groups.check_groups(lw)
    load = _load(lw, gid)
    assert pids[1] not in load and sorted(load.values()) == [4, 5]
    ev = _events(lw)
    assert any("hq.2 has been offline for over 90 s" in m for m in ev)
    assert any("moved 3 devices from hq.2" in m for m in ev)
    a = _alert(lw, gid)
    assert a is not None and a.title == "Poller group failover: HQ" and "hq.2 offline" in a.detail
    assert sum(len(ids) for _, ids in pushed) == 3     # the 3 moved devices are polled now

    lw.hub.conns[pids[1]] = object()          # back
    lw.hub.lost_at.pop(pids[1])
    groups.check_groups(lw)
    assert _load(lw, gid) == {pids[0]: 3, pids[1]: 3, pids[2]: 3}
    assert _alert(lw, gid) is None
    assert any("hq.2 is back" in m for m in _events(lw))


def test_nothing_moves_without_a_connected_member(app):
    lw, gid, pids, _ = _setup(app, n_pollers=2, n_devices=4)
    groups.check_groups(lw)
    for pid in pids:
        _go_offline(lw, pid)
    before = _load(lw, gid)
    groups.check_groups(lw)
    assert _load(lw, gid) == before
    assert "aren't being polled" in _alert(lw, gid).detail


def test_server_restart_gives_pollers_time_to_reconnect(app):
    lw, gid, pids, _ = _setup(app)
    groups.check_groups(lw)
    before = _load(lw, gid)
    lw.hub.conns.pop(pids[2])                 # not reconnected yet since the process started a moment ago
    groups.check_groups(lw)
    assert _load(lw, gid) == before


def test_integrations_fail_over_to_a_poller_that_supports_them(app):
    lw, gid, pids, _ = _setup(app, n_devices=0)
    with lw.db.session() as s:
        i = Integration(kind="unifi", name="UniFi", config_enc="x", group_id=gid, poller_id=pids[1])
        s.add(i)
        s.flush()
        iid = i.id
    groups.check_groups(lw)
    _go_offline(lw, pids[1])
    groups.check_groups(lw)
    with lw.db.session() as s:
        assert s.get(Integration, iid).poller_id == pids[2]    # hq.1's image doesn't run unifi
    lw.hub.conns[pids[1]] = object()
    lw.hub.lost_at.pop(pids[1])
    groups.check_groups(lw)
    with lw.db.session() as s:
        assert s.get(Integration, iid).poller_id == pids[2]    # local APIs stay put when a member comes back
    assert any("1 local API" in m for m in _events(lw))


def test_results_from_a_group_mate_count_only_when_newer(app):
    lw, gid, pids, _ = _setup(app, n_devices=1)
    with lw.db.session() as s:
        other = Poller(name="elsewhere", key_hash="kx")
        s.add(other)
        s.flush()
        dev = s.scalar(select(Device))
        dev.poller_id = pids[1]
        did, oid = dev.id, other.id

    def send(pid, ts, bid):
        with lw.db.session() as s:
            ingest_batch(s, pid, {"batch_id": bid, "items": [{"kind": "device", "device_id": did, "ts": ts,
                                                              "ping": {"rtt_ms": 1.0, "loss_pct": 0}}]})
        with lw.db.session() as s:
            return s.get(Device, did).last_polled

    t0 = time.time()
    first = send(pids[1], t0, "b1")
    assert send(pids[0], t0 + 60, "b2") > first          # a mate's newer result counts
    latest = send(pids[1], t0 + 120, "b3")
    assert send(pids[0], t0 + 30, "b4") == latest         # an older one from a mate is ignored
    assert send(oid, t0 + 600, "b5") == latest            # a poller outside the group is never trusted


def test_groups_from_the_pollers_page(logged_in, app):
    lw = app.state.lw
    with lw.db.session() as s:
        ps = [Poller(name=f"site-{i}", key_hash=f"h{i}") for i in range(3)]
        s.add_all(ps)
        s.flush()
        pids = [p.id for p in ps]
        s.add(Device(hostname="core", ip="10.1.0.1", poller_id=pids[0], extra={}))
        s.add(Device(hostname="edge", ip="10.1.0.2", poller_id=pids[0], extra={}))
        s.add(Device(hostname="far", ip="10.9.0.1", poller_id=pids[2], extra={}))
    for pid in pids[:2]:
        lw.hub.conns[pid] = object()
    page = logged_in.get("/pollers").text
    assert "Poller groups" in page and "New poller group" in page

    r = logged_in.post("/pollers/groups", data={"name": "Branch", "failover_s": "5", "member_ids": [str(pids[0]), str(pids[1])],
                                               "adopt": "on"}, follow_redirects=True)
    assert "Saved poller group Branch" in r.text
    with lw.db.session() as s:
        g = s.scalar(select(PollerGroup))
        assert g.failover_s == groups.MIN_FAILOVER         # clamped
        gid = g.id
        assert {d.hostname: d.group_id for d in s.scalars(select(Device))} == {"core": gid, "edge": gid, "far": None}
        assert sorted(d.poller_id for d in s.scalars(select(Device).where(Device.group_id == gid))) == sorted(pids[:2])

    # a new device on the group
    form = logged_in.get("/devices/new").text
    assert f'value="g:{gid}"' in form and "Poller groups (shared, with failover)" in form
    r = logged_in.post("/devices/new", data={"hostname": "ap", "ip": "10.1.0.3", "type": "Network", "poller_id": f"g:{gid}",
                                             "ping": "on"}, follow_redirects=True)
    assert "group Branch" in r.text
    with lw.db.session() as s:
        ap = s.scalar(select(Device).where(Device.hostname == "ap"))
        assert ap.group_id == gid and ap.poller_id in pids[:2]
        apid = ap.id
    edit = logged_in.get(f"/devices/{apid}/edit").text
    assert f'value="g:{gid}" selected' in edit

    # pinning it back to one poller leaves the group
    logged_in.post(f"/devices/{apid}/edit", data={"hostname": "ap", "ip": "10.1.0.3", "type": "Network",
                                                  "poller_id": str(pids[2]), "ping": "on"})
    with lw.db.session() as s:
        ap = s.get(Device, apid)
        assert ap.group_id is None and ap.poller_id == pids[2]

    assert "group Branch" in logged_in.get("/pollers").text
    r = logged_in.post(f"/pollers/groups/{gid}/delete", follow_redirects=True)
    assert "Deleted poller group Branch" in r.text
    with lw.db.session() as s:
        assert s.scalar(select(PollerGroup)) is None
        assert all(d.group_id is None for d in s.scalars(select(Device)))
        assert all(p.group_id is None for p in s.scalars(select(Poller)))


def test_empty_group_cannot_take_devices(logged_in, app):
    lw = app.state.lw
    with lw.db.session() as s:
        s.add(PollerGroup(name="Empty"))
        s.add(Poller(name="p1", key_hash="z1"))
        s.flush()
        gid = s.scalar(select(PollerGroup.id))
    r = logged_in.post("/devices/new", data={"hostname": "x", "ip": "10.2.0.1", "type": "Network", "poller_id": f"g:{gid}",
                                             "ping": "on"})
    assert r.status_code == 400 and "has no pollers yet" in r.text


def test_failover_end_to_end(app, live_server, tmp_path):
    """Two real pollers on a live server: they split the group's devices, and one takes all of them when the other goes."""
    from .test_poller_cmds import _connect, _login
    lw = app.state.lw

    async def wait_for(cond, what):
        for _ in range(200):
            if cond():
                return
            await asyncio.sleep(0.05)
        raise AssertionError(what)

    async def scenario():
        http = await _login(live_server)
        a, task_a, pa = await _connect(live_server, app, http, tmp_path / "a", name="hq-a")
        b, task_b, pb = await _connect(live_server, app, http, tmp_path / "b", name="hq-b")
        r = await http.post("/pollers/groups", data={"name": "HQ", "member_ids": [str(pa), str(pb)]})
        assert "Saved poller group HQ" in r.text
        with lw.db.session() as s:
            gid = s.scalar(select(PollerGroup.id))
            for i in range(4):
                s.add(Device(hostname=f"sw{i}", ip=f"192.0.2.{i + 1}", group_id=gid, poller_id=pa, ping=True,
                             source="ping", extra={}))
        await asyncio.to_thread(groups.check_groups, lw)
        await wait_for(lambda: len(a.devices) == 2 and len(b.devices) == 2, "devices were not shared 2 and 2")

        task_b.cancel()                       # hq-b goes away
        await wait_for(lambda: pb not in lw.hub.conns, "hq-b did not disconnect")
        lw.hub.lost_at[pb] -= 1000            # ...and stays away past the failover time
        await asyncio.to_thread(groups.check_groups, lw)
        await wait_for(lambda: len(a.devices) == 4, "hq-a did not take over hq-b's devices")
        assert "Poller group failover: HQ" in (await http.get("/alerts")).text
        task_a.cancel()
        await http.aclose()
    asyncio.run(scenario())
