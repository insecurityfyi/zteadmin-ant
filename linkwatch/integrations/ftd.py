"""Cisco Secure Firewall Threat Defense (FTD, formerly Firepower), read-only, called by a poller.

An FTD is managed one of three ways, and the integration's **Managed by** setting picks the API:

* ``fdm``: Firepower/Secure Firewall Device Manager, on the firewall itself. One firewall per integration.
    POST /api/fdm/latest/fdm/token              sign in (grant_type password) and sign out (grant_type revoke_token)
    GET  /api/fdm/latest/operational/systeminfo/default        model, serial, software, VDB and SRU versions
    GET  /api/fdm/latest/devicesettings/default/devicehostnames  host name
    GET  /api/fdm/latest/devices/default/interfaces             interface settings (logical name, description, mode)
    GET  /api/fdm/latest/devices/default/s2sconnectionprofiles  site-to-site peers (best effort, to show peers that are down)
    GET  /api/fdm/latest/license/smartlicenses                  smart licences (best effort)
    POST /api/fdm/latest/action/command                         show commands: interface, cpu usage, memory, conn count,
                                                                failover, vpn-sessiondb l2l/anyconnect, arp, route
* ``fmc``: an on-prem Firewall Management Center, which manages many FTDs. Every FTD it manages becomes a device.
    POST /api/fmc_platform/v1/auth/generatetoken (Basic)  sign in; ``revokeaccess`` signs out
    GET  /api/fmc_platform/v1/info/serverversion          FMC version
    GET  /api/fmc_config/v1/domain/{d}/devices/devicerecords?expanded=true      managed FTDs, health, versions
    GET  .../devicerecords/{id}/physicalinterfaces, subinterfaces, etherchannelinterfaces, vlaninterfaces,
         virtualtunnelinterfaces                                                interfaces (settings)
    GET  .../devicerecords/{id}/operational/commands?command=show ip|show failover|show route|show arp|show version|
         show vpn-sessiondb (FMC 6.6+; only that short list of show commands is allowed there)
    GET  /api/fmc_config/v1/domain/{d}/devicehapairs/ftddevicehapairs?expanded=true   HA pairs and who is active
    GET  /api/fmc_config/v1/domain/{d}/policy/ftds2svpns                    site-to-site VPN topologies
    GET  /api/fmc_config/v1/domain/{d}/health/tunnelstatuses[/{topology}]   live site-to-site tunnel state (FMC 7.1+)
* ``cdfmc``: the cloud-delivered FMC in Security Cloud Control (formerly CDO). Same API as FMC under the tenant's API
  base URL, signed in with an API token (Bearer) instead of a user name; the domain comes from /info/domain.

FMC allows 120 API requests a minute; on HTTP 429 the integration waits and retries. FMC can't run ``show interface``,
``show cpu`` or ``show memory`` remotely, so interface traffic, CPU and memory need SNMP on each FTD (add it as an SNMP
device and VisCon1 shows both on one device). FDM can run them, so an FDM integration has them without SNMP.
"""
from __future__ import annotations

import time
from typing import Any

import httpx

from . import ftd_cli as cli
from .base import Field, Integration, IntegrationError, Record, host_url, verify_field
from .pfsense import port_index

FDM = "/api/fdm/latest"
FMC_CFG = "/api/fmc_config/v1/domain/{d}"
MODES = (("fdm", "FDM: the firewall's own device manager"), ("fmc", "FMC: on-prem Firewall Management Center"),
         ("cdfmc", "cdFMC: cloud-delivered FMC in Security Cloud Control"))
FMC_IF_KINDS = ("physicalinterfaces", "subinterfaces", "etherchannelinterfaces", "vlaninterfaces", "virtualtunnelinterfaces")
MAX_RETRY_WAIT = 90.0
HEALTH = {"green": "up", "recovered": "up", "yellow": "warn", "red": "warn", "disabled": "unknown", "unknown": "unknown",
          "black": "unknown", "blue": "up"}


def _pick(d: Any, *keys, default=None):
    for k in keys:
        v = d.get(k) if isinstance(d, dict) else None
        if v not in (None, "", [], {}):
            return v
    return default


def _name(v: Any) -> str | None:
    return v.get("name") if isinstance(v, dict) else (v if isinstance(v, str) else None)


def _items(body: Any) -> list[dict]:
    if isinstance(body, dict):
        body = body.get("items")
    return [x for x in body or [] if isinstance(x, dict)] if isinstance(body, list) else []


def _ipv4(cfg: Any) -> tuple[str | None, str | None, str | None]:
    """(address, mask, method) from an FDM or FMC ipv4 block."""
    if not isinstance(cfg, dict):
        return None, None, None
    if "static" in cfg or "dhcp" in cfg or "pppoe" in cfg:              # FMC
        st = cfg.get("static") or {}
        return st.get("address"), st.get("netmask"), "static" if st else "dhcp" if "dhcp" in cfg else "pppoe" if "pppoe" in cfg else None
    addr = cfg.get("ipAddress") or {}                                    # FDM
    if isinstance(addr, dict):
        return addr.get("ipAddress"), addr.get("netmask"), str(cfg.get("ipType") or "").lower() or None
    return None, None, None


class FTD(Integration):
    kind = "ftd"
    label = "Cisco Secure Firewall (FTD)"
    runs_on = "poller"
    description = ("Firepower Threat Defense through FDM, FMC or cdFMC: system and health, interfaces, site-to-site and "
                   "remote access VPN, HA, routes and ARP. Read-only.")
    fields = [
        Field("mode", "Managed by", "select", default="fdm", choices=MODES,
              help="FDM if you manage the firewall on its own web page; FMC or cdFMC if a management center does (then every FTD it manages is read)."),
        Field("host", "Address", help="FDM: the firewall's management IP. FMC: the FMC's address. cdFMC: your tenant's API "
                                      "base URL, for example https://api.us.security.cisco.com/firewall/v1/cdfmc."),
        Field("username", "Username", required=False, help="FDM and FMC. A dedicated read-only user (see the setup steps)."),
        Field("password", "Password", "password", required=False),
        Field("api_token", "API token", "password", required=False, help="cdFMC only: an API-only user's token from Security Cloud Control."),
        Field("domain", "FMC domain", required=False, help="FMC and cdFMC. Leave blank for Global, or name a subdomain such as Global/Branches."),
        Field("devices", "Only these FTDs", required=False, help="FMC and cdFMC. Comma-separated device names; blank reads every managed FTD."),
        verify_field(),
    ]
    _sleep = staticmethod(time.sleep)

    def __init__(self, config: dict[str, Any], http: httpx.Client | None = None):
        super().__init__(config, http)
        self.mode = str(config.get("mode") or "fdm").lower()
        if self.mode not in {m for m, _ in MODES}:
            raise IntegrationError(f"Unknown management type {self.mode!r}")
        if self.mode == "cdfmc":
            if not str(config.get("api_token") or "").strip():
                raise IntegrationError("Missing: API token (cdFMC signs in with a Security Cloud Control API token)")
            v = str(config["host"]).strip().rstrip("/")
            self.base = v if v.startswith(("http://", "https://")) else "https://" + v
        else:
            if not (str(config.get("username") or "").strip() and str(config.get("password") or "")):
                raise IntegrationError("Missing: Username and Password")
            self.base = host_url(config["host"])
        self.headers: dict[str, str] = {"Accept": "application/json"}
        self.domain = ""
        self._token = ""

    # http ---------------------------------------------------------------
    def _send(self, method: str, path: str, **kw) -> httpx.Response:
        url = path if path.startswith("http") else f"{self.base}{path}"
        waited = 0.0
        while True:
            try:
                r = self.http.request(method, url, headers={**self.headers, **kw.pop("headers", {})}, **kw)
            except httpx.HTTPError as exc:
                raise IntegrationError(f"Could not reach {httpx.URL(url).host}: {exc.__class__.__name__}") from exc
            if r.status_code != 429 or waited >= MAX_RETRY_WAIT:
                return r
            try:
                wait = min(float(r.headers.get("Retry-After") or 10), 30.0)
            except ValueError:
                wait = 10.0
            self.progress(detail=f"rate limited, waiting {wait:.0f} s")
            self._sleep(wait)
            waited += wait

    @staticmethod
    def _json(r: httpx.Response) -> Any:
        try:
            return r.json()
        except ValueError:
            return None

    def _message(self, r: httpx.Response) -> str:
        body = self._json(r)
        msg = None
        if isinstance(body, dict):
            err = body.get("error") if isinstance(body.get("error"), dict) else body
            msgs = err.get("messages") if isinstance(err.get("messages"), list) else []
            msg = (msgs[0].get("description") if msgs and isinstance(msgs[0], dict) else None) or err.get("message") or err.get("description")
        return str(msg or r.reason_phrase or f"HTTP {r.status_code}")[:300]

    def _get(self, path: str, params: dict | None = None) -> Any:  # type: ignore[override]
        r = self._send("GET", path, params=params)
        if r.status_code in (401, 403):
            raise IntegrationError(f"GET {httpx.URL(self.base + path).path} was refused (HTTP {r.status_code}): {self._message(r)}")
        if r.status_code >= 400:
            raise IntegrationError(f"GET {httpx.URL(self.base + path).path} returned HTTP {r.status_code}: {self._message(r)}")
        return self._json(r)

    def _optional(self, label: str, fn, quiet: bool = True):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - one missing panel, not a failed sync
            text = str(exc)
            if quiet and any(f"HTTP {c}" in text for c in (404, 405)):
                self.data["not_offered"].append(label)
            else:
                self.data["unavailable"].append(f"{label}: {text}")
            return None

    # collection ---------------------------------------------------------
    def collect(self) -> list[Record]:
        self.data = {"type": "ftd", "mode": self.mode, "unavailable": [], "not_offered": [], "devices": [], "interfaces": [],
                     "tunnels": [], "gateways": [], "ha": []}
        if self.mode == "fdm":
            self._fdm_login()
            try:
                return self._fdm()
            finally:
                self._fdm_logout()
        self._fmc_login()
        try:
            return self._fmc()
        finally:
            self._fmc_logout()

    # ================================================================ FDM
    def _fdm_login(self) -> None:
        body = {"grant_type": "password", "username": self.config["username"], "password": self.config["password"]}
        r = self._send("POST", f"{FDM}/fdm/token", json=body, headers={"Content-Type": "application/json"})
        if r.status_code == 404:
            raise IntegrationError("No FDM API at this address (HTTP 404). If a management center manages this firewall, "
                                   "choose FMC or cdFMC instead; FDM's API is off when an FMC manages the FTD.")
        if r.status_code in (400, 401, 403):
            raise IntegrationError(f"The firewall refused the sign-in (HTTP {r.status_code}): {self._message(r)}. Check the "
                                   "user name and password, and that the user can sign in to FDM.")
        if r.status_code >= 400:
            raise IntegrationError(f"Sign-in returned HTTP {r.status_code}: {self._message(r)}")
        tok = (self._json(r) or {}).get("access_token")
        if not tok:
            raise IntegrationError("The firewall's sign-in reply had no access token. Is this an FTD managed by FDM?")
        self._token = tok
        self.headers["Authorization"] = f"Bearer {tok}"

    def _fdm_logout(self) -> None:
        if not self._token:
            return
        try:
            self.http.post(f"{self.base}{FDM}/fdm/token", headers=self.headers,
                           json={"grant_type": "revoke_token", "access_token": self._token, "token_to_revoke": self._token})
        except httpx.HTTPError:
            pass

    def _fdm_cmd(self, command: str) -> str:
        r = self._send("POST", f"{FDM}/action/command", json={"commandInput": command, "type": "Command"},
                       headers={"Content-Type": "application/json"})
        if r.status_code >= 400:
            raise IntegrationError(f"'{command}' returned HTTP {r.status_code}: {self._message(r)}")
        body = self._json(r) or {}
        return str(body.get("commandOutput") or "") if isinstance(body, dict) else ""

    def _fdm(self) -> list[Record]:
        self.progress(stage="System", done=0, total=4)
        si = self._get(f"{FDM}/operational/systeminfo/default") or {}
        hn = _items(self._optional("Host name", lambda: self._get(f"{FDM}/devicesettings/default/devicehostnames")))
        conf = {}
        for i in _items(self._optional("Interface settings", lambda: self._get(f"{FDM}/devices/default/interfaces", {"limit": 500}))):
            ip, mask, method = _ipv4(i.get("ipv4"))
            conf[i.get("hardwareName") or i.get("name")] = {"nameif": i.get("name"), "description": i.get("description"),
                                                             "enabled": i.get("enabled"), "ip": ip, "mask": mask, "method": method,
                                                             "mode": i.get("mode")}
        run = lambda label, cmd: self._optional(label, lambda: self._fdm_cmd(cmd), quiet=False)

        self.progress(stage="Show commands", done=1)
        ver = cli.show_version(run("Version", "show version") or "")
        cpu = cli.cpu_usage(run("CPU", "show cpu usage") or "")
        mem = cli.memory_used(run("Memory", "show memory") or "")
        conns, conns_max = cli.conn_count(run("Connections", "show conn count") or "")
        ifs_text = run("Interfaces", "show interface")
        fo_text = run("High availability", "show failover")
        arp = cli.show_arp(run("ARP", "show arp") or "")
        routes = cli.default_routes(run("Routes", "show route") or "")

        self.progress(stage="VPN", done=2)
        l2l_text = run("Site-to-site VPN", "show vpn-sessiondb l2l")
        ra_text = run("Remote access VPN", "show vpn-sessiondb anyconnect")
        peers = _items(self._optional("Site-to-site peers", lambda: self._get(f"{FDM}/devices/default/s2sconnectionprofiles", {"limit": 200})))
        lic = self._optional("Licences", lambda: self._get(f"{FDM}/license/smartlicenses", {"limit": 50}))
        if lic is not None:
            self.data["licenses"] = [{"name": str(_pick(x, "licenseType", "name", default="?")).replace("_", " ").title(),
                                      "status": "in compliance" if x.get("compliant", True) else "out of compliance",
                                      "count": x.get("count")} for x in _items(lic)]

        self.progress(stage="Building", done=3)
        host = self.config["host"]
        serial = _pick(si, "serialNumber") or ver.get("serial")
        name = _pick(hn[0] if hn else {}, "hostname") or ver.get("hostname") or host
        ext = serial or host
        sw = _pick(si, "softwareVersion") or ver.get("version")
        model = _pick(si, "platformModel", "applianceModel", "modelNumber") or ver.get("model") or ver.get("hardware")
        vdb = si.get("vdbVersion") if isinstance(si.get("vdbVersion"), dict) else {}
        sru = si.get("sruVersion") if isinstance(si.get("sruVersion"), dict) else {}
        uptime_s = ver.get("uptime_s")
        dev = {"id": ext, "name": name, "model": model, "version": sw, "serial": serial, "ip": host_url(host).split("://", 1)[1].split(":")[0],
               "vdb": _pick(vdb, "vdbCurrentVersion", "vdbVersion"), "sru": _pick(sru, "sruVersion"),
               "uptime": ver.get("uptime"), "uptime_s": uptime_s, "cpu": cpu, "mem": mem, "conns": conns, "conns_max": conns_max,
               "ha": cli.show_failover(fo_text or "")}
        live = cli.show_interface(ifs_text) if ifs_text else []
        rows = self._iface_rows(ext, name, conf, live)
        tunnels = cli.vpn_l2l(l2l_text) if l2l_text is not None else None
        if tunnels is not None:
            have = {t["remote"] for t in tunnels}
            for p in peers:                       # configured peers with no session are down
                remote = _pick(p, "remotePeerIpAddress", "remoteIpAddress", "peerAddress", "remotePeerAddress")
                remote = _pick(remote, "value", "ipAddress") if isinstance(remote, dict) else remote
                if remote and remote not in have:
                    tunnels.append({"kind": "IPsec", "name": p.get("name") or remote, "remote": remote, "up": False, "state": "no session"})
                elif remote:
                    for t in tunnels:
                        if t["remote"] == remote:
                            t["name"] = p.get("name") or t["name"]
        return self._finish([(dev, rows, live, arp, routes, tunnels, cli.vpn_users(ra_text) if ra_text is not None else None)])

    # ================================================================ FMC / cdFMC
    def _fmc_login(self) -> None:
        if self.mode == "cdfmc":
            self.headers["Authorization"] = f"Bearer {self.config['api_token']}"
            body = self._get("/api/fmc_platform/v1/info/domain")
            doms = [(d.get("name"), d.get("uuid")) for d in _items(body)]
            self.domain = self._pick_domain(doms)
            return
        r = self._send("POST", "/api/fmc_platform/v1/auth/generatetoken",
                       auth=httpx.BasicAuth(self.config["username"], self.config["password"]))
        if r.status_code == 404:
            raise IntegrationError("No FMC API at this address (HTTP 404). Check the address, or pick FDM if the firewall "
                                   "manages itself.")
        if r.status_code in (401, 403):
            raise IntegrationError(f"The FMC refused the sign-in (HTTP {r.status_code}). Check the user name and password, "
                                   "and that the user's role allows REST API access.")
        if r.status_code >= 400:
            raise IntegrationError(f"FMC sign-in returned HTTP {r.status_code}: {self._message(r)}")
        tok = r.headers.get("X-auth-access-token")
        if not tok:
            raise IntegrationError("The FMC's sign-in reply had no access token.")
        self._token = tok
        self.headers["X-auth-access-token"] = tok
        doms: list[tuple[str | None, str | None]] = []
        try:
            import json
            doms = [(d.get("name"), d.get("uuid")) for d in json.loads(r.headers.get("DOMAINS") or "[]") if isinstance(d, dict)]
        except ValueError:
            pass
        if not doms and r.headers.get("DOMAIN_UUID"):
            doms = [("Global", r.headers["DOMAIN_UUID"])]
        self.domain = self._pick_domain(doms)

    def _pick_domain(self, doms: list[tuple[str | None, str | None]]) -> str:
        want = str(self.config.get("domain") or "").strip().lower()
        doms = [(n, u) for n, u in doms if u]
        if not doms:
            raise IntegrationError("The management center returned no domains for this account.")
        if want:
            for n, u in doms:
                if str(n or "").lower() in (want, f"global/{want}"):
                    return str(u)
            raise IntegrationError(f"No domain named {self.config['domain']!r}. This account can use: " + ", ".join(str(n) for n, _ in doms))
        return str(next((u for n, u in doms if str(n).lower() == "global"), doms[0][1]))

    def _fmc_logout(self) -> None:
        if self.mode == "fmc" and self._token:
            try:
                self.http.post(f"{self.base}/api/fmc_platform/v1/auth/revokeaccess", headers=self.headers)
            except httpx.HTTPError:
                pass

    def _cfg(self, path: str) -> str:
        return FMC_CFG.format(d=self.domain) + path

    def _all(self, path: str, params: dict | None = None, cap: int = 5000) -> list[dict]:
        """Every item of a paged FMC list."""
        out: list[dict] = []
        offset = 0
        while True:
            body = self._get(self._cfg(path), {"limit": 1000, "offset": offset, **(params or {})})
            page = _items(body)
            out.extend(page)
            paging = (body or {}).get("paging") or {} if isinstance(body, dict) else {}
            count = paging.get("count") if isinstance(paging.get("count"), int) else None
            offset += len(page)
            if not page or len(out) >= cap or (count is not None and offset >= count) or (count is None and not paging.get("next")):
                return out

    def _fmc_cmd(self, dev_id: str, command: str, parameters: str = "") -> str:
        params = {"command": command}
        if parameters:
            params["parameters"] = parameters
        body = self._get(self._cfg(f"/devices/devicerecords/{dev_id}/operational/commands"), params)
        return "\n".join(str(i.get("commandOutput") or "") for i in _items(body))

    def _fmc(self) -> list[Record]:
        ver = self._optional("FMC version", lambda: _items(self._get("/api/fmc_platform/v1/info/serverversion")))
        if ver:
            self.data["manager"] = {"version": _pick(ver[0], "serverVersion"), "vdb": _pick(ver[0], "vdbVersion"),
                                    "sru": _pick(ver[0], "sruVersion"), "geo": _pick(ver[0], "geoVersion")}
        self.progress(stage="Devices", done=0, total=4)
        devs = self._all("/devices/devicerecords", {"expanded": "true"})
        only = {x.strip().lower() for x in str(self.config.get("devices") or "").split(",") if x.strip()}
        if only:
            devs = [d for d in devs if str(d.get("name") or "").lower() in only or str(d.get("hostName") or "").lower() in only]
        pairs = self._optional("HA pairs", lambda: self._all("/devicehapairs/ftddevicehapairs", {"expanded": "true"})) or []
        ha_of: dict[str, dict] = {}
        for p in pairs:
            md = p.get("metadata") or {}
            pri, sec = p.get("primary") or {}, p.get("secondary") or {}
            ps = _pick(md.get("primaryStatus") or {}, "currentStatus")
            ss = _pick(md.get("secondaryStatus") or {}, "currentStatus")
            healthy = {str(ps).lower(), str(ss).lower()} == {"active", "standby"}
            row = {"name": p.get("name"), "primary": _name(pri), "secondary": _name(sec), "primary_state": ps,
                   "secondary_state": ss, "healthy": healthy if ps and ss else None}
            self.data["ha"].append(row)
            for side, st, other in ((pri, ps, sec), (sec, ss, pri)):
                if side.get("id"):
                    ha_of[side["id"]] = {"enabled": True, "pair": p.get("name"), "this_state": st,
                                         "other": _name(other), "other_state": ss if st is ps else ps, "healthy": row["healthy"]}

        per_dev = []
        n = len(devs)
        for k, d in enumerate(devs):
            self.progress(stage="Interfaces and show commands", done=1, detail=f"{d.get('name')} ({k + 1} of {n})")
            per_dev.append(self._fmc_device(d, ha_of.get(d.get("id") or "")))

        self.progress(stage="VPN", done=2)
        self._fmc_tunnels({d.get("id"): d.get("name") for d in devs}, per_dev)
        self.progress(stage="Building", done=3)
        return self._finish(per_dev)

    def _fmc_device(self, d: dict, ha: dict | None) -> tuple:
        did = str(d.get("id") or "")
        md = d.get("metadata") or {}
        name = d.get("name") or d.get("hostName") or did
        serial = _pick(md, "deviceSerialNumber") or _pick(d, "deviceSerialNumber", "serialNumber")
        conf: dict[str, dict] = {}
        for kind in FMC_IF_KINDS:
            label = f"{name}: {kind.replace('interfaces', ' interfaces').replace('virtualtunnel', 'virtual tunnel')}"
            for i in self._optional(label, lambda kind=kind: self._all(f"/devices/devicerecords/{did}/{kind}", {"expanded": "true"})) or []:
                hw = str(i.get("name") or "")
                if kind == "subinterfaces" and i.get("subIntfId") is not None and "." not in hw:
                    hw = f"{hw}.{i['subIntfId']}"
                if kind == "virtualtunnelinterfaces" and not hw.lower().startswith(("tunnel", "virtual")) and i.get("tunnelId") is not None:
                    hw = f"Tunnel{i['tunnelId']}"
                ip, mask, method = _ipv4(i.get("ipv4"))
                conf[hw] = {"nameif": i.get("ifname"), "description": i.get("description"), "enabled": i.get("enabled"),
                            "ip": ip, "mask": mask, "method": method, "zone": _name(i.get("securityZone")),
                            "vlan": i.get("vlanId"), "mac": i.get("activeMACAddress"), "mode": i.get("mode"),
                            "tunnel_mode": "ipsec" if kind == "virtualtunnelinterfaces" else None,
                            "tunnel_src_if": _name(i.get("tunnelSource")), "tunnel_dst": _pick(i, "tunnelDestination")}
        run = lambda label, cmd, params="": self._optional(f"{name}: {label}", lambda: self._fmc_cmd(did, cmd, params))
        current = cli.show_ip(run("addresses", "show ip") or "")
        for hw, c in current.items():
            row = conf.setdefault(hw, {"enabled": True})
            row.update({"nameif": row.get("nameif") or c["nameif"], "ip": c["ip"], "mask": c["mask"], "method": row.get("method") or c["method"]})
        ver = cli.show_version(run("version", "show version") or "")
        fo = cli.show_failover(run("failover", "show failover") or "")
        arp = cli.show_arp(run("ARP", "show arp") or "")
        routes = cli.default_routes(run("routes", "show route") or "")
        ra_text = run("remote access VPN", "show vpn-sessiondb", "anyconnect")
        ext = serial or did
        health = str(d.get("healthStatus") or "").lower()
        dev = {"id": ext, "fmc_id": did, "name": name, "model": _pick(d, "model", "modelType"), "version": _pick(d, "sw_version"),
               "serial": serial, "ip": d.get("hostName"), "health": health or None, "access_policy": _name(d.get("accessPolicy")),
               "health_policy": _name(d.get("healthPolicy")), "mode": _pick(d, "ftdMode"),
               "vdb": _pick(md, "vdbVersion"), "sru": _pick(md, "sruVersion"), "snort": _pick(md, "snortEngine"),
               "deploy": _pick(d, "deploymentStatus"), "uptime": ver.get("uptime"), "uptime_s": ver.get("uptime_s"),
               "ha": {**(ha or {}), **{k: v for k, v in (fo or {}).items() if v is not None}} if (ha or fo) else None}
        rows = self._iface_rows(ext, name, conf, [])
        users = cli.vpn_users(ra_text) if ra_text else ([] if ra_text == "" else None)
        return (dev, rows, [], arp, routes, None, users)

    def _fmc_tunnels(self, names: dict, per_dev: list[tuple]) -> None:
        """Site-to-site tunnel state: one list call on newer FMCs, else one call per VPN topology."""
        topos = self._optional("VPN topologies", lambda: self._all("/policy/ftds2svpns", {"expanded": "true"}))
        if topos is not None:
            self.data["topologies"] = [{"name": t.get("name"), "type": t.get("topologyType"), "route_based": t.get("routeBased"),
                                        "ikev1": t.get("ikeV1Enabled"), "ikev2": t.get("ikeV2Enabled")} for t in topos]
        try:
            stats = self._all("/health/tunnelstatuses", {"expanded": "true"})
        except IntegrationError as exc:
            stats = None
            if not any(f"HTTP {c}" in str(exc) for c in (400, 404, 405)):
                self.data["unavailable"].append(f"Tunnel status: {exc}")
        if stats is None and topos:
            stats = []
            for t in topos[:100]:
                got = self._optional(f"Tunnel status for {t.get('name')}", lambda t=t: self._get(self._cfg(f"/health/tunnelstatuses/{t['id']}")))
                stats += _items(got) or ([got] if isinstance(got, dict) and got.get("state") else [])
        if stats is None:
            self.data["not_offered"].append("Tunnel status (needs FMC 7.1 or newer)")
            return
        ext_of = {dev["fmc_id"]: dev["id"] for dev, *_ in per_dev}
        for s in stats:
            a, b = s.get("peerA") or {}, s.get("peerB") or {}
            state = str(s.get("state") or "").upper()
            ip = lambda p: ((p.get("ipAddresses") or {}).get("v4") or [None])[0] if isinstance(p.get("ipAddresses"), dict) else None
            pa, pb = _name(a.get("device")) or ip(a), _name(b.get("device")) or ip(b)
            owner = ext_of.get((a.get("device") or {}).get("id")) or ext_of.get((b.get("device") or {}).get("id"))
            vti = (a.get("vtiInterface") or {}) if isinstance(a.get("vtiInterface"), dict) else {}
            self.data["tunnels"].append({
                "kind": "IPsec", "name": s.get("name") or f"{pa} – {pb}", "topology": _name(s.get("vpnTopology")),
                "route_based": (s.get("vpnTopology") or {}).get("routeBased") if isinstance(s.get("vpnTopology"), dict) else None,
                "local": pa, "remote": pb, "remote_ip": ip(b), "local_ip": ip(a), "owner": owner, "device_name": names.get((a.get("device") or {}).get("id")),
                "up": state == "TUNNEL_UP", "state": {"TUNNEL_UP": "up", "TUNNEL_DOWN": "down"}.get(state, "unknown"),
                "message": s.get("message"), "since": s.get("lastChange"), "vti": vti.get("name")})

    # ================================================================ shared
    def _iface_rows(self, ext: str, dev_name: str, conf: dict[str, dict], live: list[dict]) -> list[dict]:
        """One row per interface, merging live ``show interface`` output (FDM) over the configured settings."""
        rows: dict[str, dict] = {}
        for hw, c in conf.items():
            if not hw:
                continue
            rows[hw] = {"owner": ext, "device_name": dev_name, "device": hw, "name": c.get("nameif") or hw,
                        "nameif": c.get("nameif"), "description": c.get("description"), "zone": c.get("zone"),
                        "ip": c.get("ip"), "mask": cli.mask_bits(c.get("mask")) if c.get("mask") else None, "method": c.get("method"),
                        "vlan": c.get("vlan"), "mac": cli.mac_colons(c.get("mac")), "tunnel": c.get("tunnel_mode"),
                        "tunnel_src": c.get("tunnel_src_if"), "tunnel_dst": c.get("tunnel_dst"),
                        "state": None if c.get("enabled") is not False else "admin down"}
        for i in live:
            r = rows.setdefault(i["hw"], {"owner": ext, "device_name": dev_name, "device": i["hw"]})
            r.update({k: v for k, v in {
                "name": i.get("nameif") or r.get("name") or i["hw"], "nameif": i.get("nameif") or r.get("nameif"),
                "description": r.get("description") or i.get("description"), "mac": i.get("mac"), "mtu": i.get("mtu"),
                "ip": i.get("ip") or r.get("ip"), "mask": cli.mask_bits(i["mask"]) if i.get("mask") else r.get("mask"),
                "vlan": i.get("vlan") or r.get("vlan"), "speed_mbps": i.get("speed_mbps"),
                "tunnel": i.get("tunnel_mode") or r.get("tunnel"), "tunnel_dst": i.get("tunnel_dst") or r.get("tunnel_dst"),
                "tunnel_src": i.get("tunnel_src_if") or r.get("tunnel_src"),
                "state": "up" if i["oper"] == "up" else "admin down" if i["admin"] == "down" else "down",
                "in_bytes": i.get("in_bytes"), "out_bytes": i.get("out_bytes"), "in_errors": i.get("in_errors"),
                "out_errors": i.get("out_errors")}.items()})
        return sorted(rows.values(), key=lambda r: str(r.get("device")))

    def _finish(self, per_dev: list[tuple]) -> list[Record]:
        recs: list[Record] = []
        users_all: list[dict] | None = None
        for dev, rows, live, arp, routes, tunnels, users in per_dev:
            ext, name = dev["id"], dev["name"]
            by_nameif = {r.get("nameif"): r for r in rows if r.get("nameif")}
            self.data["interfaces"].extend(rows)
            for t in tunnels or []:
                t.update(owner=ext, device_name=name)
            if tunnels is not None:
                self.data["tunnels"].extend(tunnels)
            if users is not None:
                users_all = (users_all or []) + [{**u, "device_name": name} for u in users]
            gws = []
            for g in routes:
                r = by_nameif.get(g["nameif"]) or {}
                gws.append({"owner": ext, "device_name": name, "name": g["nameif"], "gateway": g["gateway"], "protocol": g.get("protocol"),
                            "state": "down" if r.get("state") in ("down", "admin down") else "up"})
            self.data["gateways"].extend(gws)
            dev["arp_count"] = len(arp)
            self.data["devices"].append(dev)

            ha = dev.get("ha") or {}
            wan_down = [g["name"] for g in gws if g["state"] == "down"]
            mine = [t for t in self.data["tunnels"] if t.get("owner") == ext]
            problems = []
            if ha.get("enabled") and ha.get("healthy") is False:
                problems.append(f"HA {ha.get('this_state') or '?'} / peer {ha.get('other_state') or '?'}")
            if wan_down:
                problems.append(f"default route out of {', '.join(wan_down)} is down")
            health = dev.get("health")
            status = HEALTH.get(health or "", "up") if self.mode != "fdm" else "up"
            if problems and status == "up":
                status = "warn"
            if health in ("red", "yellow"):
                problems.insert(0, f"FMC health {'critical' if health == 'red' else 'warning'}")
            bits = [f"FTD {dev.get('version') or '?'}"]
            if dev.get("conns") is not None:
                bits.append(f"{dev['conns']:,} connections")
            if mine:
                bits.append(f"{sum(1 for t in mine if t.get('up'))}/{len(mine)} tunnels up")
            if users is not None:
                bits.append(f"{len(users)} VPN user{'s' if len(users) != 1 else ''}")
            if ha.get("enabled"):
                bits.append(f"HA {ha.get('this_state') or 'on'}")
            ips = sorted({r["ip"] for r in rows if r.get("ip")} | ({dev["ip"]} if dev.get("ip") and dev["ip"][0].isdigit() else set()))
            macs = sorted({r["mac"] for r in rows if r.get("mac")})
            hw_of = {r.get("nameif"): r.get("device") for r in rows}
            extra: dict[str, Any] = {"version": dev.get("version"), "uptime": dev.get("uptime"), "ha": ha.get("this_state"),
                                     "connections": dev.get("conns"), "manager": self.mode.upper() if self.mode != "cdfmc" else "cdFMC"}
            if ips:
                extra["ips"] = ips
            if macs:
                extra["macs"] = macs
                extra["mac"] = macs[0]
            if arp:
                extra["arp"] = [{"ip": a["ip"], "mac": a["mac"], "ifindex": port_index(hw_of.get(a["nameif"]) or a["nameif"])} for a in arp][:2048]
            rec = Record(external_id=ext, hostname=str(name), ip=dev.get("ip") if dev.get("ip") and dev["ip"][0].isdigit() else (ips[0] if ips else None),
                         type="Firewall", platform=f"Cisco {dev.get('model') or 'FTD'} FTD {dev.get('version') or ''}".replace("Cisco Cisco", "Cisco").strip(),
                         site=None, status=status, cpu=dev.get("cpu"), mem=dev.get("mem"), uptime_s=dev.get("uptime_s"),
                         serial=dev.get("serial"), detail=", ".join(problems + bits), extra=extra)
            ports = [{"ifindex": port_index(r["device"]), "name": r["device"], "alias": r.get("nameif") or r.get("description") or "",
                      "admin": "down" if r.get("state") == "admin down" else "up", "oper": "up" if r.get("state") == "up" else "down",
                      "mac": r.get("mac"), "speed_mbps": r.get("speed_mbps") if r.get("state") == "up" else None,
                      "in_octets": r.get("in_bytes"), "out_octets": r.get("out_bytes"),
                      "in_errors": r.get("in_errors"), "out_errors": r.get("out_errors"), "counter_bits": 64}
                     for r in rows if live and r.get("in_bytes") is not None]
            if ports:
                rec["ports"] = ports
            recs.append(rec)
        if users_all is not None:
            self.data["vpn_users"] = users_all
        # each site-to-site tunnel is its own object (an integration object, not a device: see integrations/base.py
        # object_kind), so a tunnel going down raises the usual down alert
        seen = set()
        for t in self.data["tunnels"]:
            key = f"{t.get('owner') or 'fmc'}-vpn-{t.get('topology') or ''}-{t.get('name')}"
            if key in seen or not t.get("name"):
                continue
            seen.add(key)
            recs.append(Record(
                external_id=key[:250], hostname=f"{t.get('device_name') or t.get('local') or 'FTD'} VPN {t['name']}"[:250],
                ip=t.get("remote_ip") or (t.get("remote") if str(t.get("remote") or "")[:1].isdigit() else None),
                type="VPN tunnel", platform="Cisco FTD IPsec", site=None,
                status="up" if t.get("up") else ("unknown" if t.get("state") == "unknown" else "down"),
                detail=", ".join(x for x in (f"Peer {t.get('remote') or '?'}", t.get("topology") and f"topology {t['topology']}",
                                             t.get("message") or t.get("state")) if x),
                extra={"incoming_bytes": t.get("in_bytes"), "outgoing_bytes": t.get("out_bytes")}))
        return recs
