import time

import httpx
import respx

from linkwatch.integrations import build
from linkwatch.server import syncprogress


def setup_function():
    syncprogress.clear()


def test_stages_steps_and_last_run():
    assert syncprogress.start(7)
    assert not syncprogress.start(7)                      # one sync at a time per integration
    syncprogress.update(7, stage="ZIA", done=0, total=4)
    syncprogress.update(7, detail="1,000 read so far")
    syncprogress.update(7, stage="ZPA", done=1)
    sp = syncprogress.get(7)
    assert sp["running"] and sp["stage"] == "ZPA" and sp["percent"] == 25 and sp["detail"] is None
    assert [x["stage"] for x in sp["steps"]] == ["Starting", "ZIA"]
    assert list(syncprogress.running()) == [7]
    syncprogress.finish(7, ok=True)
    sp = syncprogress.get(7)
    assert not sp["running"] and sp["percent"] == 100 and sp["last"]["ok"] and syncprogress.running() == {}
    assert syncprogress.start(7)                          # free again


@respx.mock
def test_zscaler_reports_each_product():
    respx.post("https://acme.zslogin.net/oauth2/v1/token").mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.get("https://api.zsapi.net/zdx/v1/apps").mock(return_value=httpx.Response(200, json=[]))
    respx.get("https://api.zsapi.net/zcc/papi/public/v1/getDevices").mock(return_value=httpx.Response(200, json=[]))
    seen = []
    z = build("zscaler", {"vanity_domain": "acme", "client_id": "id", "client_secret": "s",
                          "zia": False, "zpa": False, "zdx": True, "zcc": True, "ai": False})
    z.progress_cb = lambda **kw: seen.append(kw)
    z.collect()
    stages = [(k["stage"], k["done"], k["total"]) for k in seen if k["stage"]]
    assert stages == [("ZDX application scores", 0, 2), ("Client Connector devices", 1, 2)]


def test_progress_callback_errors_are_ignored():
    z = build("zscaler", {"vanity_domain": "acme", "client_id": "id", "client_secret": "s"})
    z.progress_cb = lambda **kw: 1 / 0
    z.progress("ZIA")                                     # must not raise


def test_sync_now_runs_in_background_and_reports(logged_in, app, monkeypatch):
    from linkwatch.server.models import Integration
    with app.state.lw.db.session() as s:
        integ = Integration(kind="zscaler", name="Z", status="never", config_enc=app.state.lw.vault.seal(
            {"vanity_domain": "acme", "client_id": "id", "client_secret": "s"}))
        s.add(integ)
        s.flush()
        iid = integ.id

    def fake_collect(self):
        self.progress("ZIA locations and tunnels", done=0, total=2)
        time.sleep(0.3)
        self.progress("ZPA App Connectors", done=1)
        time.sleep(0.3)
        self.data = {"type": "zscaler", "products": {}, "unavailable": []}
        return []
    monkeypatch.setattr("linkwatch.integrations.zscaler.Zscaler.collect", fake_collect)

    r = logged_in.post(f"/integrations/{iid}/sync", follow_redirects=False)
    assert r.status_code == 303
    page = logged_in.get(f"/integrations/{iid}/overview").text
    assert f'data-sync="{iid}" data-running="1"' in page and "Syncing" in page and "disabled" in page
    assert str(iid) in logged_in.get("/ui/sync").json()
    assert "syncing" in logged_in.get("/integrations").text
    r = logged_in.post(f"/integrations/{iid}/sync")                 # second press while running
    assert "already running" in r.text
    for _ in range(50):
        sp = logged_in.get(f"/ui/sync/{iid}").json()
        if not sp["running"]:
            break
        time.sleep(0.1)
    assert not sp["running"] and sp["last"]["ok"]
    assert [x["stage"] for x in sp["steps"]][-3:] == ["ZIA locations and tunnels", "ZPA App Connectors", "Saving results"]
    assert "Last sync took" in logged_in.get(f"/integrations/{iid}/overview").text
