"""Shared pieces for API integrations.

An integration talks to one platform's API and returns a list of ``Record``
dicts, the same shape for every platform. Integrations marked
``runs_on = "poller"`` reach on-prem gear and are executed by a poller inside
the LAN; ``runs_on = "server"`` ones call cloud APIs from the VPS.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar, TypedDict

import httpx

USER_AGENT = "linkwatch/0.1"
STATUSES = ("up", "down", "warn", "unknown", "off")


class IntegrationError(RuntimeError):
    pass


class Record(TypedDict, total=False):
    external_id: str          # stable ID on the platform; required
    hostname: str             # display name; required
    ip: str | None
    type: str                 # Switch, Firewall, Hypervisor, VM, Zscaler...
    platform: str             # model / product and version
    site: str | None
    status: str               # one of STATUSES
    cpu: float | None         # percent
    mem: float | None         # percent
    uptime_s: int | None
    serial: str | None
    detail: str               # one line shown in the UI
    extra: dict[str, Any]
    ports: list[dict[str, Any]]   # optional, same shape as SNMP ports (ifindex, name, in_octets...)
    entity: str               # optional: "device" (default), or an OBJECT_KINDS key for things that aren't boxes


# What an integration reports that is not a box on the network: kept on the integration's own page
# (server/models.py IntegrationObject), never in the Devices inventory or on the maps.
OBJECT_KINDS = {
    "location": "Location",
    "tunnel": "Tunnel",
    "site": "Site",
    "application": "Application",
    "zone": "Zone",
    "summary": "Summary",
}
SSE_KINDS = ("cloudflare", "netskope", "cato", "prisma")


def object_kind(integration_kind: str, rec: dict[str, Any]) -> str | None:
    """None when the record is a real device (firewall, switch, AP, VM, NAS, connector VM...), else its OBJECT_KINDS key.

    An integration can say so itself with ``entity``. Older pollers don't send it, and rows saved before this
    existed have only the external ID, type and product, so the rules below recognise each integration's objects
    from those. Anything not recognised stays a device.
    """
    ent = str(rec.get("entity") or "").strip().lower()
    if ent:
        return None if ent == "device" else (ent if ent in OBJECT_KINDS else "summary")
    ext = str(rec.get("external_id") or "")
    typ = str(rec.get("type") or "")
    if typ == "VPN tunnel":                              # FortiGate and FTD site-to-site tunnels
        return "tunnel"
    if integration_kind == "zscaler":
        for prefix, kind in (("zia-loc-", "location"), ("zia-gre-", "tunnel"), ("zdx-app-", "application"),
                             ("ztb-site-", "site"), ("zcc-summary", "summary"), ("ai-summary", "summary")):
            if ext.startswith(prefix):
                return kind
        return None                                      # ZPA App Connectors are VMs on the customer's network
    if integration_kind == "zsai":
        return "summary" if ext == "zsai-fleet" else None
    if integration_kind in SSE_KINDS:
        if ext.startswith("sites-connector-"):           # Cloudflare Magic WAN Connector: an appliance
            return None
        if ext.startswith("sites-"):
            return "site"
        if ext.startswith("private-"):
            # Cloudflare Tunnels and Prisma service connections are tunnels; NPA publishers and ZTNA connectors are VMs
            return "tunnel" if integration_kind == "cloudflare" or ext.startswith("private-sc-") else None
        if ext.startswith("zones-"):
            return "zone"
        return "summary"                                 # users/policy/apps/dlp/gateway/access/dex/audit roll-ups
    return None


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    kind: str = "text"        # text | password | bool | number | select
    required: bool = True
    help: str = ""
    default: Any = ""
    choices: tuple[tuple[str, str], ...] = ()     # (value, label) pairs for kind="select"


def verify_field() -> Field:
    return Field("verify_tls", "Verify the TLS certificate", "bool", required=False, default=True,
                 help="Untick for devices that use a self-signed certificate.")


class Integration:
    kind: ClassVar[str] = ""
    label: ClassVar[str] = ""
    runs_on: ClassVar[str] = "server"
    description: ClassVar[str] = ""
    fields: ClassVar[list[Field]] = []

    def __init__(self, config: dict[str, Any], http: httpx.Client | None = None):
        self.config = config
        missing = [f.label for f in self.fields if f.required and f.kind != "bool" and not str(config.get(f.name, "")).strip()]
        if missing:
            raise IntegrationError("Missing: " + ", ".join(missing))
        self._own_http = http is None
        self.http = http or httpx.Client(
            timeout=30.0,
            verify=bool(config.get("verify_tls", True)),
            headers={"User-Agent": USER_AGENT},
            follow_redirects=False,
        )

    def collect(self) -> list[Record]:  # pragma: no cover - abstract
        raise NotImplementedError

    # Set by whoever runs collect() to see how far it has got (the server's sync progress bar). Optional.
    progress_cb: Any = None

    def progress(self, stage: str | None = None, done: int | None = None, total: int | None = None,
                 detail: str | None = None) -> None:
        """Report a stage ("ZIA"), how many of ``total`` stages are done, or a detail ("2,000 devices so far")."""
        if self.progress_cb is not None:
            try:
                self.progress_cb(stage=stage, done=done, total=total, detail=detail)
            except Exception:  # noqa: BLE001 - progress must never break a sync
                pass

    # Optional extra payload beyond device records (UniFi clients, SSIDs, WAN...). Set by collect().
    data: dict[str, Any] | None = None

    def test(self) -> str:
        records = self.collect()
        return f"Connected. Found {len(records)} object{'s' if len(records) != 1 else ''}."

    def close(self) -> None:
        if self._own_http:
            self.http.close()

    # helpers ------------------------------------------------------------
    def _get(self, url: str, **kw) -> httpx.Response:
        try:
            resp = self.http.get(url, **kw)
        except httpx.HTTPError as exc:
            raise IntegrationError(f"Could not reach {httpx.URL(url).host}: {exc.__class__.__name__}") from exc
        if resp.status_code in (401, 403):
            raise IntegrationError(f"{httpx.URL(url).host} rejected the credentials (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            raise IntegrationError(f"GET {httpx.URL(url).path} returned HTTP {resp.status_code}")
        return resp


def host_url(value: str, default_port: int | None = None) -> str:
    """Accept '10.0.0.1', '10.0.0.1:8006' or 'https://10.0.0.1:8006/' and return 'https://host[:port]'."""
    v = value.strip().rstrip("/")
    if not v.startswith(("http://", "https://")):
        v = "https://" + v
    url = httpx.URL(v)
    port = url.port or default_port
    return f"{url.scheme}://{url.host}" + (f":{port}" if port else "")


def pct(used: float | None, total: float | None) -> float | None:
    if not used or not total:
        return None if total in (None, 0) else 0.0
    return round(100.0 * float(used) / float(total), 1)
