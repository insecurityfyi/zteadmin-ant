"""Cisco Secure Firewall Threat Defense: FDM, FMC and cdFMC."""
from __future__ import annotations

import copy
import json

import httpx
import pytest
import respx
from sqlalchemy import select

from linkwatch.integrations import build
from linkwatch.integrations import ftd_cli as cli
from linkwatch.integrations.base import IntegrationError

SHOW_INTERFACE = """Interface GigabitEthernet0/0 "outside", is up, line protocol is up
  Hardware is en_vtun rev00, BW 1000 Mbps, DLY 10 usec
	Auto-Duplex(Full-duplex), Auto-Speed(1000 Mbps)
	Description: Comcast fibre
	MAC address 0050.56b3.1a2b, MTU 1500
	IP address 203.0.113.2, subnet mask 255.255.255.248
	91234 packets input, 9000000000 bytes, 0 no buffer
	Received 0 broadcasts, 0 runts, 0 giants
	3 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored, 0 abort
	81234 packets output, 1000000000 bytes, 0 underruns
	0 output errors, 0 collisions, 0 interface resets
  Traffic Statistics for "outside":
	91234 packets input, 1 bytes
	81234 packets output, 2 bytes
Interface GigabitEthernet0/1 "inside", is up, line protocol is up
  Hardware is en_vtun rev00, BW 1000 Mbps, DLY 10 usec
	MAC address 0050.56b3.1a2c, MTU 1500
	IP address 192.168.10.1, subnet mask 255.255.255.0
	10 packets input, 2000 bytes, 0 no buffer
	20 packets output, 4000 bytes, 0 underruns
Interface GigabitEthernet0/1.20 "guest", is up, line protocol is up
  Hardware is en_vtun rev00, BW 1000 Mbps, DLY 10 usec
	VLAN identifier 20
	MAC address 0050.56b3.1a2c, MTU 1500
	IP address 192.168.20.1, subnet mask 255.255.255.0
	1 packets input, 64 bytes, 0 no buffer
	1 packets output, 64 bytes, 0 underruns
Interface Tunnel1 "vti-hq", is up, line protocol is up
  Hardware is Virtual Tunnel, BW 10000 Mbps
	MAC address 0000.0000.0000, MTU 1500
	IP address 169.254.10.1, subnet mask 255.255.255.252
	Tunnel Interface Information:
	  Source interface: outside	IP address: 203.0.113.2
	  Destination IP address: 198.51.100.1
	  Mode: ipsec ipv4	IPsec profile: hq
	5 packets input, 500 bytes, 0 no buffer
	6 packets output, 600 bytes, 0 underruns
Interface GigabitEthernet0/2 "", is administratively down, line protocol is down
  Hardware is en_vtun rev00, BW 1000 Mbps, DLY 10 usec
	MAC address 0050.56b3.1a2d, MTU not set
	IP address unassigned
	0 packets input, 0 bytes, 0 no buffer
	0 packets output, 0 bytes, 0 underruns
"""
SHOW_VERSION = """-------------------[ ftd-branch ]--------------------
Model                     : Cisco Firepower 1120 Threat Defense (77) Version 7.2.5 (Build 208)
UUID                      : 1b2c3d4e
-------------------------------------------------------
Cisco Adaptive Security Appliance Software Version 9.18(3)
ftd-branch up 12 days 3 hours
Hardware:   FPR-1120, 7934 MB RAM, CPU Atom C3000 series
Serial Number: JAD24120ABC
"""
SHOW_FAILOVER = """Failover On
Failover unit Primary
Failover LAN Interface: folink GigabitEthernet0/7 (up)
This host: Primary - Active
Other host: Secondary - Failed
"""
SHOW_L2L = """Session Type: LAN-to-LAN

Connection   : 198.51.100.1
Index        : 1                      IP Addr      : 198.51.100.1
Protocol     : IKEv2 IPsec
Encryption   : IKEv2: (1)AES256  IPsec: (1)AES256
Bytes Tx     : 123456                 Bytes Rx     : 654321
Login Time   : 10:00:00 UTC Mon Nov 30 2026
Duration     : 1d 2h:03m:04s
"""
SHOW_ANYCONNECT = """Session Type: AnyConnect

Username     : ada                    Index        : 7
Assigned IP  : 10.99.0.5              Public IP    : 198.51.100.77
Protocol     : AnyConnect-Parent SSL-Tunnel
Bytes Tx     : 1000                   Bytes Rx     : 2000
Group Policy : RA-Staff               Tunnel Group : RA
Login Time   : 09:00:00 UTC Tue Dec 1 2026
"""
SHOW_ARP = """	outside 203.0.113.1 0011.2233.4455 12
	inside 192.168.10.50 a4bb.6d01.0203 30
	inside 192.168.10.1 0050.56b3.1a2c alias
"""
SHOW_ROUTE = """Codes: L - local, C - connected, S - static
Gateway of last resort is 203.0.113.1 to network 0.0.0.0

S*       0.0.0.0 0.0.0.0 [1/0] via 203.0.113.1, outside
C        192.168.10.0 255.255.255.0 is directly connected, inside
"""
SHOW_IP = """System IP Addresses:
Interface                Name                   IP address      Subnet mask     Method
GigabitEthernet0/0       outside                203.0.113.10    255.255.255.248 CONFIG
Current IP Addresses:
Interface                Name                   IP address      Subnet mask     Method
GigabitEthernet0/0       outside                203.0.113.9     255.255.255.248 DHCP
GigabitEthernet0/1       inside                 10.20.0.1       255.255.255.0   CONFIG
"""
CMDS = {"show version": SHOW_VERSION, "show cpu usage": "CPU utilization for 5 seconds = 4%; 1 minute: 3%; 5 minutes: 2%",
        "show memory": "Free memory:  5000 bytes (66%)\nUsed memory:  2500 bytes (34%)\n",
        "show conn count": "1834 in use, 9000 most used", "show interface": SHOW_INTERFACE, "show failover": SHOW_FAILOVER,
        "show arp": SHOW_ARP, "show route": SHOW_ROUTE, "show vpn-sessiondb l2l": SHOW_L2L, "show vpn-sessiondb anyconnect": SHOW_ANYCONNECT}


def test_cli_parsers():
    ifs = {i["hw"]: i for i in cli.show_interface(SHOW_INTERFACE)}
    o = ifs["GigabitEthernet0/0"]
    assert (o["nameif"], o["oper"], o["mac"], o["ip"], o["mask"], o["in_bytes"], o["out_bytes"], o["in_errors"], o["speed_mbps"]) == \
        ("outside", "up", "00:50:56:b3:1a:2b", "203.0.113.2", "255.255.255.248", 9_000_000_000, 1_000_000_000, 3, 1000)
    assert o["description"] == "Comcast fibre"
    assert ifs["GigabitEthernet0/1.20"]["vlan"] == 20
    t = ifs["Tunnel1"]
    assert (t["tunnel_mode"], t["tunnel_dst"], t["tunnel_src_if"]) == ("ipsec", "198.51.100.1", "outside")
    assert ifs["GigabitEthernet0/2"]["admin"] == "down" and ifs["GigabitEthernet0/2"]["nameif"] is None
    assert cli.mask_bits("255.255.255.248") == 29 and cli.mask_bits("24") == 24 and cli.mask_bits("255.0.255.0") is None
    v = cli.show_version(SHOW_VERSION)
    assert (v["model"], v["version"], v["serial"], v["hostname"], v["uptime_s"]) == \
        ("Cisco Firepower 1120 Threat Defense (77)", "7.2.5", "JAD24120ABC", "ftd-branch", 12 * 86400 + 3 * 3600)
    assert cli.show_failover(SHOW_FAILOVER) == {"enabled": True, "this_role": "Primary", "this_state": "Active",
                                                "other_role": "Secondary", "other_state": "Failed", "link": "folink", "healthy": False}
    assert cli.show_failover("Failover Off\n") == {"enabled": False, "healthy": True}
    [l2l] = cli.vpn_l2l(SHOW_L2L)
    assert (l2l["remote"], l2l["out_bytes"], l2l["in_bytes"], l2l["uptime"]) == ("198.51.100.1", 123456, 654321, "1d 2h:03m:04s")
    [u] = cli.vpn_users(SHOW_ANYCONNECT)
    assert (u["user"], u["tunnel_ip"], u["remote"], u["group"]) == ("ada", "10.99.0.5", "198.51.100.77", "RA-Staff")
    assert cli.show_arp(SHOW_ARP) == [{"nameif": "outside", "ip": "203.0.113.1", "mac": "00:11:22:33:44:55"},
                                      {"nameif": "inside", "ip": "192.168.10.50", "mac": "a4:bb:6d:01:02:03"}]
    assert cli.default_routes(SHOW_ROUTE) == [{"gateway": "203.0.113.1", "nameif": "outside", "protocol": "S"}]
    assert cli.show_ip(SHOW_IP)["GigabitEthernet0/0"]["ip"] == "203.0.113.9"
    assert cli.cpu_usage(CMDS["show cpu usage"]) == 3.0 and cli.memory_used(CMDS["show memory"]) == 34.0
    assert cli.conn_count(CMDS["show conn count"]) == (1834, 9000)


# ------------------------------------------------------------------ FDM
FDM = "https://10.0.0.1/api/fdm/latest"


def fdm_command(request: httpx.Request) -> httpx.Response:
    cmd = json.loads(request.content)["commandInput"]
    assert request.headers["Authorization"] == "Bearer tok-1"
    if cmd not in CMDS:
        return httpx.Response(422, json={"error": {"messages": [{"description": "Invalid command"}]}})
    return httpx.Response(200, json={"commandInput": cmd, "commandOutput": CMDS[cmd], "type": "command"})


def mock_fdm():
    tokens = []

    def token(request):
        body = json.loads(request.content)
        tokens.append(body["grant_type"])
        if body["grant_type"] == "password":
            if body["password"] != "pw":
                return httpx.Response(400, json={"message": "Invalid credentials"})
            return httpx.Response(200, json={"access_token": "tok-1", "refresh_token": "r", "expires_in": 1800})
        return httpx.Response(200, json={})
    respx.post(f"{FDM}/fdm/token").mock(side_effect=token)
    respx.post(f"{FDM}/action/command").mock(side_effect=fdm_command)
    respx.get(f"{FDM}/operational/systeminfo/default").mock(return_value=httpx.Response(200, json={
        "softwareVersion": "7.2.5-208", "serialNumber": "JAD24120ABC", "platformModel": "Cisco Firepower 1120 Threat Defense",
        "vdbVersion": {"vdbCurrentVersion": "376"}, "sruVersion": {"sruVersion": "2026-11-20-001-vrt"}}))
    respx.get(f"{FDM}/devicesettings/default/devicehostnames").mock(return_value=httpx.Response(200, json={"items": [{"hostname": "ftd-branch"}]}))
    respx.get(f"{FDM}/devices/default/interfaces").mock(return_value=httpx.Response(200, json={"items": [
        {"name": "inside", "hardwareName": "GigabitEthernet0/1", "description": "Staff LAN", "enabled": True,
         "ipv4": {"ipType": "STATIC", "ipAddress": {"ipAddress": "192.168.10.1", "netmask": "255.255.255.0"}}}]}))
    respx.get(f"{FDM}/devices/default/s2sconnectionprofiles").mock(return_value=httpx.Response(200, json={"items": [
        {"name": "HQ", "remotePeerIpAddress": {"value": "198.51.100.1"}},
        {"name": "DR-site", "remotePeerIpAddress": {"value": "198.51.100.2"}}]}))
    respx.get(f"{FDM}/license/smartlicenses").mock(return_value=httpx.Response(404, json={}))
    return tokens


@respx.mock
def test_fdm_collects_everything():
    tokens = mock_fdm()
    integ = build("ftd", {"mode": "fdm", "host": "10.0.0.1", "username": "viscon", "password": "pw"})
    recs = integ.collect()
    assert tokens == ["password", "revoke_token"]
    fw = recs[0]
    assert (fw["hostname"], fw["external_id"], fw["type"], fw["cpu"], fw["mem"], fw["status"]) == \
        ("ftd-branch", "JAD24120ABC", "Firewall", 3.0, 34.0, "warn")
    assert "HA Active / peer Failed" in fw["detail"] and "1,834 connections" in fw["detail"]
    assert fw["platform"] == "Cisco Firepower 1120 Threat Defense FTD 7.2.5-208"
    assert fw["extra"]["macs"] == ["00:50:56:b3:1a:2b", "00:50:56:b3:1a:2c", "00:50:56:b3:1a:2d"]     # not the tunnel's 0000.0000.0000
    assert {"203.0.113.2", "192.168.10.1", "169.254.10.1"} <= set(fw["extra"]["ips"])
    assert {a["ip"] for a in fw["extra"]["arp"]} == {"203.0.113.1", "192.168.10.50"}
    ports = {p["name"]: p for p in fw["ports"]}
    assert ports["GigabitEthernet0/0"]["in_octets"] == 9_000_000_000 and ports["GigabitEthernet0/2"]["admin"] == "down"
    d = integ.data
    rows = {r["device"]: r for r in d["interfaces"]}
    assert rows["GigabitEthernet0/1"]["description"] == "Staff LAN" and rows["GigabitEthernet0/1"]["mask"] == 24
    assert rows["Tunnel1"]["tunnel"] == "ipsec" and rows["GigabitEthernet0/1.20"]["vlan"] == 20
    tun = {t["name"]: t for t in d["tunnels"]}
    assert tun["HQ"]["up"] and tun["HQ"]["in_bytes"] == 654321 and tun["DR-site"]["up"] is False
    assert d["vpn_users"][0]["user"] == "ada"
    assert d["gateways"] == [{"owner": "JAD24120ABC", "device_name": "ftd-branch", "name": "outside", "gateway": "203.0.113.1",
                              "protocol": "S", "state": "up"}]
    assert "Licences" in d["not_offered"]
    vpn = {r["hostname"]: r for r in recs if r["type"] == "VPN tunnel"}
    assert vpn["ftd-branch VPN HQ"]["status"] == "up" and vpn["ftd-branch VPN DR-site"]["status"] == "down"


@respx.mock
def test_fdm_bad_password_and_fmc_managed_box():
    mock_fdm()
    with pytest.raises(IntegrationError, match="refused the sign-in.*Invalid credentials"):
        build("ftd", {"mode": "fdm", "host": "10.0.0.1", "username": "viscon", "password": "nope"}).collect()
    respx.post("https://10.0.0.9/api/fdm/latest/fdm/token").mock(return_value=httpx.Response(404))
    with pytest.raises(IntegrationError, match="choose FMC or cdFMC"):
        build("ftd", {"mode": "fdm", "host": "10.0.0.9", "username": "u", "password": "p"}).collect()
    with pytest.raises(IntegrationError, match="Username and Password"):
        build("ftd", {"mode": "fdm", "host": "10.0.0.9"})
    with pytest.raises(IntegrationError, match="API token"):
        build("ftd", {"mode": "cdfmc", "host": "api.us.security.cisco.com/firewall/v1/cdfmc"})


# ------------------------------------------------------------------ FMC
FMC = "https://fmc.lan"
DOM = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
CFG = f"{FMC}/api/fmc_config/v1/domain/{DOM}"
DEVS = [{"id": "dev-a", "name": "ftd-hq-1", "hostName": "10.1.0.2", "model": "Cisco Firepower 2130 Threat Defense",
         "sw_version": "7.4.1", "healthStatus": "green", "accessPolicy": {"name": "HQ policy"}, "ftdMode": "ROUTED",
         "metadata": {"deviceSerialNumber": "JMX0001A", "vdbVersion": "build 380"}},
        {"id": "dev-b", "name": "ftd-hq-2", "hostName": "10.1.0.3", "model": "Cisco Firepower 2130 Threat Defense",
         "sw_version": "7.4.1", "healthStatus": "red", "metadata": {"deviceSerialNumber": "JMX0002B"}},
        {"id": "dev-c", "name": "ftd-branch-9", "hostName": "10.9.0.2", "model": "Cisco Firepower 1010 Threat Defense",
         "sw_version": "7.2.5", "healthStatus": "green", "metadata": {"deviceSerialNumber": "JAD0009C"}}]


def fmc_command(request: httpx.Request) -> httpx.Response:
    q = dict(request.url.params)
    cmd = " ".join(x for x in (q["command"], q.get("parameters")) if x)
    out = {"show ip": SHOW_IP, "show failover": "Failover Off\n", "show route": SHOW_ROUTE, "show arp": SHOW_ARP,
           "show version": SHOW_VERSION, "show vpn-sessiondb anyconnect": ""}.get(cmd)
    if out is None:
        return httpx.Response(400, json={"error": {"messages": [{"description": "Unsupported command"}]}})
    return httpx.Response(200, json={"items": [{"commandInput": cmd, "commandOutput": out, "type": "command"}], "paging": {"count": 1}})


def mock_fmc(rate_limit: bool = False):
    calls = {"429": 0, "revoked": 0}

    def gen(request):
        assert request.headers["Authorization"].startswith("Basic ")
        return httpx.Response(204, headers={"X-auth-access-token": "fmc-tok", "DOMAIN_UUID": DOM,
                                            "DOMAINS": json.dumps([{"name": "Global", "uuid": DOM}])})

    def devs(request):
        if rate_limit and calls["429"] == 0:
            calls["429"] += 1
            return httpx.Response(429, headers={"Retry-After": "2"})
        return httpx.Response(200, json={"items": DEVS, "paging": {"count": 3, "offset": 0, "limit": 1000}})

    def revoke(request):
        calls["revoked"] += 1
        return httpx.Response(204)
    respx.post(f"{FMC}/api/fmc_platform/v1/auth/generatetoken").mock(side_effect=gen)
    respx.post(f"{FMC}/api/fmc_platform/v1/auth/revokeaccess").mock(side_effect=revoke)
    respx.get(f"{FMC}/api/fmc_platform/v1/info/serverversion").mock(return_value=httpx.Response(200, json={"items": [{"serverVersion": "7.4.1 (build 172)"}]}))
    respx.get(f"{CFG}/devices/devicerecords").mock(side_effect=devs)
    respx.get(f"{CFG}/devicehapairs/ftddevicehapairs").mock(return_value=httpx.Response(200, json={"items": [
        {"name": "HQ pair", "primary": {"id": "dev-a", "name": "ftd-hq-1"}, "secondary": {"id": "dev-b", "name": "ftd-hq-2"},
         "metadata": {"primaryStatus": {"currentStatus": "Active"}, "secondaryStatus": {"currentStatus": "Standby"}}}], "paging": {"count": 1}}))
    respx.get(url__regex=rf"{CFG}/devices/devicerecords/dev-\w/physicalinterfaces").mock(return_value=httpx.Response(200, json={"items": [
        {"name": "GigabitEthernet0/0", "ifname": "outside", "enabled": True, "ipv4": {"dhcp": {"enableDefaultRouteDHCP": True}},
         "securityZone": {"name": "OUTSIDE"}},
        {"name": "GigabitEthernet0/1", "ifname": "inside", "enabled": True, "ipv4": {"static": {"address": "10.20.0.1", "netmask": "24"}},
         "activeMACAddress": "0050.5600.0001"}], "paging": {"count": 2}}))
    respx.get(url__regex=rf"{CFG}/devices/devicerecords/dev-\w/subinterfaces").mock(return_value=httpx.Response(200, json={"items": [
        {"name": "GigabitEthernet0/1", "subIntfId": 30, "vlanId": 30, "ifname": "voice", "enabled": True,
         "ipv4": {"static": {"address": "10.30.0.1", "netmask": "255.255.255.0"}}}], "paging": {"count": 1}}))
    respx.get(url__regex=rf"{CFG}/devices/devicerecords/dev-\w/virtualtunnelinterfaces").mock(return_value=httpx.Response(200, json={"items": [
        {"name": "Tunnel5", "tunnelId": 5, "ifname": "vti-dc", "enabled": True, "tunnelSource": {"name": "GigabitEthernet0/0"},
         "ipv4": {"static": {"address": "169.254.50.1", "netmask": "30"}}}], "paging": {"count": 1}}))
    respx.get(url__regex=rf"{CFG}/devices/devicerecords/dev-\w/(etherchannelinterfaces|vlaninterfaces)").mock(
        return_value=httpx.Response(200, json={"items": [], "paging": {"count": 0}}))
    respx.get(url__regex=rf"{CFG}/devices/devicerecords/dev-\w/operational/commands").mock(side_effect=fmc_command)
    respx.get(f"{CFG}/policy/ftds2svpns").mock(return_value=httpx.Response(200, json={"items": [
        {"id": "topo-1", "name": "DC mesh", "topologyType": "POINT_TO_POINT", "routeBased": True, "ikeV2Enabled": True}], "paging": {"count": 1}}))
    respx.get(f"{CFG}/health/tunnelstatuses").mock(return_value=httpx.Response(200, json={"items": [
        {"state": "TUNNEL_UP", "vpnTopology": {"name": "DC mesh", "routeBased": True},
         "peerA": {"device": {"id": "dev-a", "name": "ftd-hq-1"}, "ipAddresses": {"v4": ["203.0.113.9"]}},
         "peerB": {"device": {"id": "dev-c", "name": "ftd-branch-9"}, "ipAddresses": {"v4": ["198.51.100.9"]}}},
        {"state": "TUNNEL_DOWN", "message": "IKE negotiation failed", "vpnTopology": {"name": "DC mesh"},
         "peerA": {"device": {"id": "dev-a", "name": "ftd-hq-1"}, "ipAddresses": {"v4": ["203.0.113.9"]}},
         "peerB": {"peerType": "EXTRANET", "ipAddresses": {"v4": ["192.0.2.50"]}}}], "paging": {"count": 2}}))
    return calls


@respx.mock
def test_fmc_reads_every_managed_ftd():
    calls = mock_fmc(rate_limit=True)
    integ = build("ftd", {"mode": "fmc", "host": "fmc.lan", "username": "viscon", "password": "pw"})
    slept = []
    integ._sleep = slept.append
    recs = integ.collect()
    assert slept == [2.0] and calls["revoked"] == 1
    fws = {r["hostname"]: r for r in recs if r["type"] == "Firewall"}
    assert set(fws) == {"ftd-hq-1", "ftd-hq-2", "ftd-branch-9"}
    assert fws["ftd-hq-1"]["status"] == "up" and fws["ftd-hq-2"]["status"] == "warn"
    assert "FMC health critical" in fws["ftd-hq-2"]["detail"]
    assert fws["ftd-hq-1"]["external_id"] == "JMX0001A" and fws["ftd-hq-1"]["ip"] == "10.1.0.2"
    assert "ports" not in fws["ftd-hq-1"]           # FMC can't run show interface
    assert fws["ftd-hq-1"]["extra"]["macs"] == ["00:50:56:00:00:01"]
    d = integ.data
    assert d["manager"]["version"] == "7.4.1 (build 172)"
    hq1 = {r["device"]: r for r in d["interfaces"] if r["owner"] == "JMX0001A"}
    assert hq1["GigabitEthernet0/0"]["ip"] == "203.0.113.9"           # the DHCP address from show ip
    assert hq1["GigabitEthernet0/1.30"]["vlan"] == 30 and hq1["GigabitEthernet0/1.30"]["mask"] == 24
    assert hq1["Tunnel5"]["tunnel"] == "ipsec" and hq1["Tunnel5"]["nameif"] == "vti-dc"
    assert d["ha"][0]["healthy"] is True
    dev_hq1 = next(x for x in d["devices"] if x["name"] == "ftd-hq-1")
    assert dev_hq1["ha"]["pair"] == "HQ pair" and dev_hq1["ha"]["this_state"] == "Active"
    assert {(t["remote"], t["up"]) for t in d["tunnels"]} == {("ftd-branch-9", True), ("192.0.2.50", False)}
    assert d["vpn_users"] == [] and d["topologies"][0]["route_based"] is True
    vpn = [r for r in recs if r["type"] == "VPN tunnel"]
    assert {r["status"] for r in vpn} == {"up", "down"}
    assert any("IKE negotiation failed" in r["detail"] for r in vpn)


@respx.mock
def test_fmc_device_filter_domain_and_cdfmc():
    mock_fmc()
    integ = build("ftd", {"mode": "fmc", "host": "fmc.lan", "username": "u", "password": "p", "devices": "ftd-branch-9"})
    recs = integ.collect()
    assert [r["hostname"] for r in recs if r["type"] == "Firewall"] == ["ftd-branch-9"]
    with pytest.raises(IntegrationError, match="No domain named 'Branches'.*Global"):
        build("ftd", {"mode": "fmc", "host": "fmc.lan", "username": "u", "password": "p", "domain": "Branches"}).collect()

    base = "https://api.us.security.cisco.com/firewall/v1/cdfmc"
    respx.get(f"{base}/api/fmc_platform/v1/info/domain").mock(return_value=httpx.Response(200, json={"items": [{"name": "Global", "uuid": "cd-dom"}]}))
    route = respx.get(f"{base}/api/fmc_config/v1/domain/cd-dom/devices/devicerecords").mock(
        return_value=httpx.Response(200, json={"items": [], "paging": {"count": 0}}))
    respx.get(url__regex=rf"{base}/.*").mock(return_value=httpx.Response(404, json={}))
    integ = build("ftd", {"mode": "cdfmc", "host": base, "api_token": "scc-token"})
    assert integ.collect() == []
    assert route.calls[0].request.headers["Authorization"] == "Bearer scc-token"


# ------------------------------------------------------------------ the server side
def test_ftd_page_series_map_and_overlays(logged_in, app):
    from linkwatch.server import overlays
    from linkwatch.server.alerts import Alerter
    from linkwatch.server.fingerprint import mac_by_ip
    from linkwatch.server.ingest import ingest_integration
    from linkwatch.server.models import Device, Integration, IntegrationMetric

    with respx.mock:
        mock_fdm()
        fdm = build("ftd", {"mode": "fdm", "host": "10.0.0.1", "username": "viscon", "password": "pw"})
        fdm_recs = fdm.collect()
        mock_fmc()
        fmc = build("ftd", {"mode": "fmc", "host": "fmc.lan", "username": "u", "password": "p"})
        fmc_recs = fmc.collect()
    ids = {}
    with app.state.lw.db.session() as s:
        for name, recs, data in (("fdm", fdm_recs, fdm.data), ("fmc", fmc_recs, fmc.data)):
            integ = Integration(kind="ftd", name=f"FTD {name}", config_enc=app.state.lw.vault.seal({}), status="never")
            s.add(integ)
            s.flush()
            ingest_integration(s, Alerter(s), integ, {"ok": True, "records": copy.deepcopy(recs), "data": copy.deepcopy(data)})
            ids[name] = integ.id
        keys = {(m.integration_id, m.key) for m in s.scalars(select(IntegrationMetric))}
        devs = {d.hostname: d for d in s.scalars(select(Device))}
        assert len(devs["ftd-branch"].ports) == 5
        # site-to-site tunnels are integration objects, not devices, but keep their status and their down alert
        assert "ftd-branch VPN DR-site" not in devs
        from linkwatch.server.models import Alert, IntegrationObject
        tun = s.scalar(select(IntegrationObject).where(IntegrationObject.name == "ftd-branch VPN DR-site"))
        assert tun.kind == "tunnel" and tun.status == "down"
        assert s.scalar(select(Alert).where(Alert.ref == f"object:{tun.id}", Alert.rule_key == "device_down")).device_id is None
        assert mac_by_ip(s)["192.168.10.50"]["mac"] == "a4:bb:6d:01:02:03"
        idx = overlays.tunnel_index(s)
        nets = {(str(t["net"]), t["kind"], t["device"]) for t in idx}
        assert ("169.254.10.0/30", "ipsec", "ftd-branch") in nets
        assert ("169.254.50.0/30", "ipsec", "ftd-hq-1") in nets and ("169.254.50.0/30", "ipsec", "ftd-branch-9") in nets
        # an FMC integration's interfaces stay with their own firewall on the subnet map
        from linkwatch.server.layers import _rows
        integs = {i.id: i for i in s.scalars(select(Integration))}
        hq1 = {str(r["iface"]) for r in _rows(devs["ftd-hq-1"], integs)}
        assert "10.30.0.1/24" in hq1 and not any(x.startswith("192.168.10.") for x in hq1)
    assert {(ids["fdm"], k) for k in ("tunnels", "vpn:users", "dev:ftd-branch")} <= keys
    p = logged_in.get(f"/integrations/{ids['fdm']}/overview").text
    for text in ("DR-site", "ada", "Staff LAN", "VTI", "1,834", "degraded", "Not offered by this FDM version: Licences"):
        assert text in p, text
    p = logged_in.get(f"/integrations/{ids['fmc']}/overview").text
    for text in ("HQ pair", "ftd-branch-9", "IKE negotiation failed", "DC mesh", "FMC 7.4.1", "Firewalls"):
        assert text in p, text
    form = logged_in.get("/integrations/new?kind=ftd").text
    assert '<select name="mode"' in form and "cdFMC: cloud-delivered FMC" in form
