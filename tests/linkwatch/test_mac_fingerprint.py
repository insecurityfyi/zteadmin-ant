"""MAC fingerprinting: vendor and kind from the OUI, randomised and virtual-router MACs, SNMP ARP/FDB collection,
discovery typing, map clients and the device Hosts tab."""
import asyncio

from sqlalchemy import select

from linkwatch.common.mac import from_snmp, is_identity, is_private, is_shared, norm_mac
from linkwatch.server.fingerprint import PRIVATE, fingerprint, kind_of, type_for, vendor
from linkwatch.server.models import Device, DiscoveryJob, Integration, Port

BROTHER, HIKVISION, APC, PROXMOX = "00:80:77:12:34:56", "28:57:be:00:00:01", "00:c0:b7:aa:bb:cc", "bc:24:11:00:00:09"
INTEL, PRIV, VRRP = "00:1b:21:aa:bb:cc", "da:a1:19:12:34:56", "00:00:5e:00:01:0a"


def test_mac_helpers():
    assert norm_mac("00-1B-21-AA-BB-CC") == norm_mac("001b.21aa.bbcc") == INTEL
    assert norm_mac("ff:ff:ff:ff:ff:ff") == norm_mac("00:00:00:00:00:00") == norm_mac("nope") == ""
    assert from_snmp("00:1b:21:aa:bb:cc") == INTEL
    assert from_snmp("PQRSTU") == "50:51:52:53:54:55"           # six printable bytes the SNMP layer decoded as text
    assert from_snmp(b"\x00\x1b\x21\xaa\xbb\xcc") == INTEL
    assert is_private(PRIV) and not is_private(INTEL)
    assert is_shared(VRRP) and is_shared("00:00:0c:07:ac:01") and not is_shared(INTEL)
    assert is_identity(INTEL) and not is_identity(PRIV) and not is_identity(VRRP) and not is_identity("01:00:5e:00:00:01")


def test_vendor_kind_and_type():
    assert vendor(BROTHER) == "Brother" and kind_of("Brother") == ("Printer", "Printer")
    assert vendor(HIKVISION) == "Hikvision" and fingerprint(HIKVISION)["type"] == "Camera"
    assert vendor(APC) == "APC" and fingerprint(APC)["kind"] == "UPS / PDU"
    assert fingerprint(PROXMOX)["kind"] == "Virtual machine"
    assert fingerprint("52:54:00:12:34:56")["vendor"] == "QEMU/KVM"
    assert vendor(INTEL) == "Intel" and fingerprint(INTEL)["type"] is None      # Intel makes too many kinds of thing
    f = fingerprint(PRIV)
    assert f["vendor"] == PRIVATE and f["private"] and f["type"] is None
    assert fingerprint(VRRP)["shared"] and fingerprint(VRRP)["kind"] == "Virtual router address"
    assert type_for(BROTHER, "Network") == "Printer"
    assert type_for(BROTHER, "Switch") == "Switch"                  # SNMP's own answer wins
    assert type_for(None, "Network") == "Network"


class FakeSnmp:
    def __init__(self, tables):
        self.tables = tables

    async def walk(self, base, max_rows=5000):
        return dict(self.tables.get(base, {}))


def test_poller_reads_arp_and_forwarding_tables():
    from linkwatch.poller import snmp_extra as sx
    s = FakeSnmp({
        f"{sx.ARP}.2": {"3.10.0.0.20": BROTHER, "3.10.0.0.21": "invalid-entry", "3.10.0.0.22": PRIV},
        f"{sx.ARP}.4": {"3.10.0.0.20": 3, "3.10.0.0.22": 2},
        f"{sx.QB_FDB}.2": {"1.0.128.119.18.52.86": 5, "1.218.161.25.18.52.86": 5, "1.0.27.33.170.187.204": 1},
        f"{sx.QB_FDB}.3": {"1.0.128.119.18.52.86": 3, "1.218.161.25.18.52.86": 3, "1.0.27.33.170.187.204": 4},
        sx.BRIDGE_PORT: {"5": 10005},
    })
    arp = asyncio.run(sx.arp_table(s))
    assert arp == [{"ip": "10.0.0.20", "mac": BROTHER, "ifindex": 3}]          # invalid (type 2) and junk rows dropped
    fdb = asyncio.run(sx.fdb_table(s))
    assert {(r["mac"], r["ifindex"], r["vlan"]) for r in fdb} == {(BROTHER, 10005, 1), (PRIV, 10005, 1)}   # "self" skipped


def test_poller_falls_back_to_bridge_mib():
    from linkwatch.poller import snmp_extra as sx
    s = FakeSnmp({f"{sx.BR_FDB}.2": {"40.87.190.0.0.1": 7}, f"{sx.BR_FDB}.3": {"40.87.190.0.0.1": 3}})
    assert asyncio.run(sx.fdb_table(s)) == [{"mac": HIKVISION, "ifindex": 7, "vlan": None}]


def test_scan_attaches_macs_from_the_poller_arp_cache(tmp_path):
    from linkwatch.poller.discover import neighbour_macs, scan
    arp = tmp_path / "arp"
    arp.write_text("IP address       HW type     Flags       HW address            Mask     Device\n"
                   "10.0.0.1         0x1         0x2         00:80:77:12:34:56     *        eth0\n"
                   "10.0.0.9         0x1         0x0         00:00:00:00:00:00     *        eth0\n")
    assert neighbour_macs(str(arp)) == {"10.0.0.1": BROTHER}

    async def pinger(ip, count=1, timeout_s=1):
        return {"loss_pct": 0.0, "rtt_ms": 0.4}
    found = asyncio.run(scan(["10.0.0.1", "10.0.0.2"], [], engine=object(), pinger=pinger,
                             arp_reader=lambda: neighbour_macs(str(arp))))
    assert found == [{"ip": "10.0.0.1", "rtt_ms": 0.4, "mac": BROTHER}, {"ip": "10.0.0.2", "rtt_ms": 0.4}]


def test_ingest_keeps_interface_macs_arp_and_fdb(app):
    from linkwatch.server.alerts import Alerter
    from linkwatch.server.ingest import ingest_device
    from linkwatch.server.models import SnmpProfile
    with app.state.lw.db.session() as s:
        prof = SnmpProfile(name="v2", version="2c", config_enc="-")
        s.add(prof)
        s.flush()
        dev = Device(hostname="core", ip="10.0.0.1", type="Switch", source="snmp", snmp_profile_id=prof.id, extra={})
        s.add(dev)
        s.flush()
        item = {"device_id": dev.id, "ok": True, "ts": 1_800_000_000, "system": {"sys_name": "core"},
                "ports": [{"ifindex": 1, "name": "ge-0/0/1", "mac": "00-1B-21-AA-BB-CC"}, {"ifindex": 2, "name": "vlan1", "mac": VRRP},
                          {"ifindex": 3, "name": "lo"}],
                "arp": [{"ip": "10.0.0.20", "mac": BROTHER, "ifindex": 1}], "fdb": [{"mac": BROTHER, "ifindex": 1, "vlan": 1}]}
        assert ingest_device(s, Alerter(s), dev.poller_id, item) is dev
        assert dev.extra["macs"] == [INTEL]                    # the VRRP address belongs to the group, not this box
        assert dev.extra["arp"] == [{"ip": "10.0.0.20", "mac": BROTHER, "ifindex": 1}]
        assert dev.extra["fdb"] == [{"mac": BROTHER, "ifindex": 1, "vlan": 1}]


def test_macs_tie_records_together_and_lldp_matches_any_format(app):
    from linkwatch.server.ingest import match_local_device, resolve_device
    from linkwatch.server.topology import group_duplicates
    with app.state.lw.db.session() as s:
        snmp = Device(hostname="10.0.0.5", ip="10.0.0.5", type="Switch", source="snmp", extra={"macs": [INTEL]})
        api = Device(hostname="office-sw", type="Switch", source="unifi", external_id="x", extra={"mac": INTEL})
        fw1 = Device(hostname="fw-a", ip="10.0.0.2", type="Firewall", source="snmp", extra={"macs": [VRRP, "00:1b:21:00:00:01"]})
        fw2 = Device(hostname="fw-b", ip="10.0.0.3", type="Firewall", source="snmp", extra={"macs": [VRRP, "00:1b:21:00:00:02"]})
        s.add_all([snmp, api, fw1, fw2])
        s.flush()
        rep = group_duplicates(s.scalars(select(Device)).all())
        assert rep[snmp.id] == rep[api.id]                     # SNMP ifPhysAddress meets the API's base MAC
        assert rep[fw1.id] != rep[fw2.id]                      # a shared VRRP MAC never merges two firewalls
        assert match_local_device(s, {"hostname": "nope", "extra": {"mac": "00-1B-21-AA-BB-CC"}}) is snmp
        assert resolve_device(s, None, None, "00-1B-21-AA-BB-CC") in (snmp.id, api.id)
        assert resolve_device(s, None, None, VRRP) is None


def test_discovery_types_ping_only_hosts_from_their_mac(logged_in, app):
    with app.state.lw.db.session() as s:
        router = Device(hostname="gw", ip="10.0.0.1", type="Router", source="snmp",
                        extra={"arp": [{"ip": "10.0.0.31", "mac": HIKVISION, "ifindex": 1}]})
        s.add(router)
        job = DiscoveryJob(targets="10.0.0.0/24", status="done", total=3, scanned=3, results=[
            {"ip": "10.0.0.30", "rtt_ms": 1.0, "mac": BROTHER},                 # MAC from the poller's ARP cache
            {"ip": "10.0.0.31", "rtt_ms": 1.0},                                 # MAC from the router's ARP table
            {"ip": "10.0.0.32", "rtt_ms": 1.0, "mac": PRIV}])
        s.add(job)
        s.flush()
        jid = job.id
    page = logged_in.get(f"/discovery/{jid}").text
    assert "Brother" in page and "Hikvision" in page
    assert 'class="tag priv"' in page and "randomised" in page
    from linkwatch.server.discovery import add_from_job
    with app.state.lw.db.session() as s:
        assert add_from_job(s, s.get(DiscoveryJob, jid)) == 3
        got = {d.ip: d for d in s.scalars(select(Device).where(Device.source == "ping"))}
        assert got["10.0.0.30"].type == "Printer" and got["10.0.0.30"].extra == {"mac": BROTHER, "mac_vendor": "Brother"}
        assert got["10.0.0.31"].type == "Camera"
        assert got["10.0.0.32"].type == "Network"


def test_hosts_tab_and_map_clients_show_vendor_and_randomised_macs(logged_in, app):
    with app.state.lw.db.session() as s:
        sw = Device(hostname="access-sw", ip="10.0.0.4", type="Switch", source="snmp", status="up",
                    extra={"macs": [INTEL], "fdb": [{"mac": BROTHER, "ifindex": 3, "vlan": 10}, {"mac": PRIV, "ifindex": 4, "vlan": 10}],
                           "arp": [{"ip": "10.0.0.30", "mac": BROTHER, "ifindex": 3}]})
        s.add(sw)
        s.flush()
        s.add_all([Port(device_id=sw.id, ifindex=3, name="Gi1/0/3"), Port(device_id=sw.id, ifindex=4, name="Gi1/0/4")])
        ui = Integration(kind="unifi", name="UniFi", config_enc="-", data={"clients": [{"mac": "da:00:00:00:00:01", "name": "phone"}]})
        s.add(ui)
        did = sw.id
    page = logged_in.get(f"/devices/{did}?tab=hosts").text
    assert "Gi1/0/3" in page and "Brother" in page and "Printer" in page and "10.0.0.30" in page
    assert "mac-priv" in page and "1 randomised" in page
    overview = logged_in.get(f"/devices/{did}").text
    assert "Hosts <span" in overview and "fdb" not in overview.split("Platform data")[-1][:2000]
    from linkwatch.server.topology import build_map
    with app.state.lw.db.session() as s:
        m = build_map(s, clients=True)
    clients = {n["id"]: n for n in m["nodes"] if n.get("client")}
    assert clients["c:" + BROTHER]["platform"] == "Brother" and clients["c:" + BROTHER]["ip"] == "10.0.0.30"
    assert clients["c:" + PRIV]["private"] is True
    assert any(l["target"] == "c:" + BROTHER and l["a_port"] == "Gi1/0/3" for l in m["links"])
