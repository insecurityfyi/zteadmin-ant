"""Things integrations report that are not devices (Zscaler locations, tunnels, SSE sites, roll-ups) stay out of Devices."""
import copy

import pytest
from sqlalchemy import select

from linkwatch.integrations.base import object_kind


@pytest.mark.parametrize("kind,rec,expected", [
    ("zscaler", {"external_id": "zia-loc-11", "type": "Zscaler"}, "location"),
    ("zscaler", {"external_id": "zia-gre-7", "type": "Zscaler"}, "tunnel"),
    ("zscaler", {"external_id": "zdx-app-3", "type": "Zscaler"}, "application"),
    ("zscaler", {"external_id": "ztb-site-a", "type": "Zscaler"}, "site"),
    ("zscaler", {"external_id": "zcc-summary", "type": "Zscaler"}, "summary"),
    ("zscaler", {"external_id": "ai-summary", "type": "Zscaler"}, "summary"),
    ("zscaler", {"external_id": "zpa-ac-1", "type": "Zscaler"}, None),          # App Connector VM: a device
    ("zsai", {"external_id": "zsai-fleet"}, "summary"),
    ("netskope", {"external_id": "sites-s1"}, "site"),
    ("netskope", {"external_id": "private-p1"}, None),                         # NPA publisher VM
    ("prisma", {"external_id": "private-ztna-1"}, None),                       # ZTNA connector VM
    ("prisma", {"external_id": "private-sc-dc1"}, "tunnel"),                   # service connection
    ("cloudflare", {"external_id": "private-abc"}, "tunnel"),                  # Cloudflare Tunnel
    ("cloudflare", {"external_id": "sites-connector-9"}, None),                # Magic WAN Connector appliance
    ("cloudflare", {"external_id": "zones-z1"}, "zone"),
    ("cloudflare", {"external_id": "gateway-summary"}, "summary"),
    ("cato", {"external_id": "users-summary"}, "summary"),
    ("fortigate", {"external_id": "FGT1-vpn-hq", "type": "VPN tunnel"}, "tunnel"),
    ("fortigate", {"external_id": "FGT1", "type": "Firewall"}, None),
    ("ftd", {"external_id": "fmc-vpn-x", "type": "VPN tunnel"}, "tunnel"),
    ("starlink", {"external_id": "dish:ut1", "type": "Satellite"}, None),
    ("proxmox", {"external_id": "qemu-100", "type": "VM"}, None),
    ("unifi", {"external_id": "aa:bb", "type": "Wireless"}, None),
    ("unifi", {"external_id": "aa:bb", "entity": "site"}, "site"),               # an integration can say so itself
    ("zscaler", {"external_id": "zia-loc-1", "entity": "device"}, None),
])
def test_object_kind(kind, rec, expected):
    assert object_kind(kind, rec) == expected


ZS_RECORDS = [
    {"external_id": "zpa-ac-a1", "hostname": "ac-hq-01", "ip": "10.0.0.20", "type": "Zscaler", "status": "up", "extra": {"product": "zpa"}},
    {"external_id": "zia-loc-1", "hostname": "ZIA location HQ", "type": "Zscaler", "platform": "ZIA location", "site": "HQ",
     "status": "unknown", "extra": {"product": "zia"}},
    {"external_id": "zia-gre-7", "hostname": "ZIA GRE 203.0.113.4", "ip": "203.0.113.4", "type": "Zscaler", "platform": "ZIA GRE tunnel",
     "status": "unknown", "extra": {"product": "zia"}},
    {"external_id": "zdx-app-3", "hostname": "ZDX Salesforce", "type": "Zscaler", "status": "down", "detail": "Score 20 across 4 users",
     "extra": {"product": "zdx"}},
    {"external_id": "zcc-summary", "hostname": "Client Connector fleet", "type": "Zscaler", "status": "up", "extra": {"product": "zcc"}},
]


def _integ(s, app, kind="zscaler", name="Zscaler prod"):
    from linkwatch.server.models import Integration
    integ = Integration(kind=kind, name=name, config_enc=app.state.lw.vault.seal({}), status="never")
    s.add(integ)
    s.flush()
    return integ


def test_sync_keeps_objects_out_of_devices(logged_in, app):
    from linkwatch.server.alerts import Alerter
    from linkwatch.server.ingest import ingest_integration
    from linkwatch.server.models import Alert, Device, IntegrationObject, Site

    with app.state.lw.db.session() as s:
        integ = _integ(s, app)
        iid = integ.id
        ingest_integration(s, Alerter(s), integ, {"ok": True, "records": copy.deepcopy(ZS_RECORDS)})
        assert [d.hostname for d in s.scalars(select(Device))] == ["ac-hq-01"]
        objs = {o.external_id: o for o in s.scalars(select(IntegrationObject))}
        assert {k: o.kind for k, o in objs.items()} == {"zia-loc-1": "location", "zia-gre-7": "tunnel", "zdx-app-3": "application",
                                                        "zcc-summary": "summary"}
        assert s.scalar(select(Site).where(Site.name == "HQ")) is None        # a Zscaler location doesn't make a site
        down = s.scalar(select(Alert).where(Alert.ref == f"object:{objs['zdx-app-3'].id}"))
        assert down.rule_key == "device_down" and down.state == "open" and "ZDX Salesforce" in down.title
        assert integ.object_count == 5

    devices = logged_in.get("/devices").text
    assert "ac-hq-01" in devices and "ZIA location HQ" not in devices and "ZIA GRE" not in devices
    page = logged_in.get(f"/integrations/{iid}/overview").text
    assert "Locations, tunnels and other objects" in page and "ac-hq-01" in page and "5 total" in page
    zia = logged_in.get(f"/integrations/{iid}/overview?tab=zia").text
    assert "ZIA location HQ" in zia and "ZIA GRE 203.0.113.4" in zia and "Location" in zia
    form = logged_in.get(f"/integrations/{iid}").text
    assert "Devices from this integration" in form and "Plus 4 locations" in form

    # recovers on the next sync; dropped objects go unknown
    recs = [r for r in copy.deepcopy(ZS_RECORDS) if r["external_id"] != "zia-gre-7"]
    recs[2]["status"] = "up"
    with app.state.lw.db.session() as s:
        from linkwatch.server.models import Integration
        integ = s.get(Integration, iid)
        ingest_integration(s, Alerter(s), integ, {"ok": True, "records": recs})
        objs = {o.external_id: o for o in s.scalars(select(IntegrationObject))}
        assert objs["zdx-app-3"].status == "up" and objs["zia-gre-7"].status == "unknown"
        assert s.scalar(select(Alert).where(Alert.ref == f"object:{objs['zdx-app-3'].id}")).state == "resolved"


def test_upgrade_moves_old_device_rows(app):
    """Rows an older version saved as devices move over at start-up, keeping status, alerts and history."""
    from linkwatch.server.alerts import Alerter
    from linkwatch.server.ingest import ingest_integration
    from linkwatch.server.models import Alert, Device, Event, IntegrationObject, Neighbor

    db = app.state.lw.db
    with db.session() as s:
        integ = _integ(s, app)
        fg = _integ(s, app, "fortigate", "Branch FortiGate")
        pve = _integ(s, app, "proxmox", "PVE")
        iid = integ.id
        loc = Device(hostname="ZIA location HQ", type="Zscaler", platform="ZIA location", source="zscaler", integration_id=iid,
                     external_id="zia-loc-1", status="unknown", ping=False, extra={"product": "zia"})
        zdx = Device(hostname="ZDX Salesforce", type="Zscaler", source="zscaler", integration_id=iid, external_id="zdx-app-3",
                     status="down", status_reason="Score 20", ping=False, extra={"product": "zdx"})
        vpn = Device(hostname="fg VPN hq", type="VPN tunnel", source="fortigate", integration_id=fg.id, external_id="FGT1-vpn-hq",
                     status="up", ping=False, extra={})
        fw = Device(hostname="fg-branch", type="Firewall", source="fortigate", integration_id=fg.id, external_id="FGT1", status="up")
        vm = Device(hostname="web01", type="VM", source="proxmox", integration_id=pve.id, external_id="qemu-100", status="up")
        # a real firewall polled over SNMP that the GRE tunnel record was merged into (it matched on the source IP)
        edge = Device(hostname="edge-fw", ip="203.0.113.4", type="Firewall", source="snmp", integration_id=iid, external_id="zia-gre-7",
                      platform="ZIA GRE tunnel", sys_descr="Juniper SRX\nmore", status="up",
                      extra={"api": {"integration": "Zscaler prod", "detail": "Primary SJC"}}, detail="Primary SJC")
        s.add_all([loc, zdx, vpn, fw, vm, edge])
        s.flush()
        zdx_id, edge_id = zdx.id, edge.id
        s.add(Alert(rule_key="device_down", ref=f"device:{zdx.id}", device_id=zdx.id, severity="crit", title="Device down: ZDX Salesforce"))
        s.add(Event(kind="device", severity="crit", device_id=zdx.id, message="Device down (was up)"))
        s.add(Neighbor(device_id=fw.id, protocol="manual", remote_device_id=vpn.id, remote_name="fg VPN hq"))

    db.init()          # what a restart after the upgrade does

    with db.session() as s:
        assert sorted(d.hostname for d in s.scalars(select(Device))) == ["edge-fw", "fg-branch", "web01"]
        objs = {o.external_id: o for o in s.scalars(select(IntegrationObject))}
        assert {k: o.kind for k, o in objs.items()} == {"zia-loc-1": "location", "zdx-app-3": "application", "FGT1-vpn-hq": "tunnel"}
        assert objs["zdx-app-3"].status == "down" and objs["zdx-app-3"].status_reason == "Score 20"
        alert = s.scalar(select(Alert).where(Alert.title == "Device down: ZDX Salesforce"))
        assert alert.ref == f"object:{objs['zdx-app-3'].id}" and alert.device_id is None and alert.state == "open"
        ev = s.scalar(select(Event).where(Event.message.like("%Device down (was up)")))
        assert ev.device_id is None and ev.message.startswith("ZDX Salesforce: ")
        assert s.scalar(select(Event).where(Event.message.like("%hand-drawn map link%")))
        edge = s.get(Device, edge_id)
        assert edge.integration_id is None and edge.external_id is None and "api" not in edge.extra
        assert edge.platform == "Juniper SRX" and edge.detail is None and edge.status == "up"

    # idempotent, and the next sync carries on with the same object and alert
    db.init()
    with db.session() as s:
        from linkwatch.server.models import Integration
        assert s.scalar(select(Alert).where(Alert.title == "Device down: ZDX Salesforce")).state == "open"
        integ = s.get(Integration, iid)
        recs = copy.deepcopy(ZS_RECORDS)
        recs[3]["status"] = "up"
        ingest_integration(s, Alerter(s), integ, {"ok": True, "records": recs})
        assert len(s.scalars(select(IntegrationObject).where(IntegrationObject.external_id == "zdx-app-3")).all()) == 1
        assert s.scalar(select(Alert).where(Alert.title == "Device down: ZDX Salesforce")).state == "resolved"
        # the GRE tunnel now arrives as an object and is not merged into edge-fw again
        assert s.get(Device, edge_id).integration_id is None
        assert s.scalar(select(IntegrationObject).where(IntegrationObject.external_id == "zia-gre-7")).kind == "tunnel"
        assert s.scalar(select(Device).where(Device.id == zdx_id)) is None


def test_sync_moves_a_leftover_device_row(app):
    """If a device row for an object is still there when a sync arrives, the sync moves it and its open alert."""
    from linkwatch.server.alerts import Alerter
    from linkwatch.server.ingest import ingest_integration
    from linkwatch.server.models import Alert, Device, IntegrationObject

    with app.state.lw.db.session() as s:
        integ = _integ(s, app)
        d = Device(hostname="ZDX Salesforce", type="Zscaler", source="zscaler", integration_id=integ.id, external_id="zdx-app-3",
                   status="down", ping=False, extra={})
        s.add(d)
        s.flush()
        s.add(Alert(rule_key="device_down", ref=f"device:{d.id}", device_id=d.id, severity="crit", title="Device down: ZDX Salesforce"))
        s.flush()
        ingest_integration(s, Alerter(s), integ, {"ok": True, "records": copy.deepcopy(ZS_RECORDS)})
        obj = s.scalar(select(IntegrationObject).where(IntegrationObject.external_id == "zdx-app-3"))
        alerts = s.scalars(select(Alert).where(Alert.rule_key == "device_down")).all()
        assert [(a.ref, a.state) for a in alerts] == [(f"object:{obj.id}", "open")]     # same alert, not a second one
        assert s.scalar(select(Device).where(Device.external_id == "zdx-app-3")) is None


def test_deleting_an_integration_resolves_object_alerts(logged_in, app):
    from linkwatch.server.alerts import Alerter
    from linkwatch.server.ingest import ingest_integration
    from linkwatch.server.models import Alert, IntegrationObject

    with app.state.lw.db.session() as s:
        integ = _integ(s, app)
        iid = integ.id
        ingest_integration(s, Alerter(s), integ, {"ok": True, "records": copy.deepcopy(ZS_RECORDS)})
    r = logged_in.post(f"/integrations/{iid}/delete", follow_redirects=False)
    assert r.status_code == 303
    with app.state.lw.db.session() as s:
        assert s.scalars(select(IntegrationObject)).all() == []
        assert {a.state for a in s.scalars(select(Alert).where(Alert.ref.like("object:%")))} == {"resolved"}
