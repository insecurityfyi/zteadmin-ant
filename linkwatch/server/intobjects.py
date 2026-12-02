"""Integration objects: what an API integration reports that is not a device.

Zscaler locations and GRE tunnels, SSE sites, ZDX applications, Cloudflare zones, FortiGate and FTD site-to-site
tunnels, and fleet or policy roll-ups used to be saved as devices, so they filled the Devices inventory and device
counts. They now live in ``integration_objects`` (see ``integrations.base.object_kind`` for what counts as one), are
listed on the integration's own page and still raise the same "down" and "problem reported" alerts.

``reclassify`` runs at every start: it moves rows saved as devices by older versions over, keeping their status,
open alerts and event history, and unhooks real (SNMP or ping) devices that an object was wrongly merged into.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..integrations.base import OBJECT_KINDS, object_kind
from . import events
from .models import Alert, Device, Event, Integration, IntegrationObject, Neighbor, Site, utcnow

log = logging.getLogger("linkwatch.intobjects")
STATUSES = ("up", "down", "warn", "unknown", "off")


def kind_label(kind: str) -> str:
    return OBJECT_KINDS.get(kind, kind.title())


def _site(s: Session, name: str | None) -> Site | None:
    """An existing site by name. Objects never create sites (a Zscaler location is not one of your sites)."""
    name = (name or "").strip()
    return s.scalar(select(Site).where(Site.name == name)) if name else None


def set_status(s: Session, obj: IntegrationObject, integ: Integration, status: str, reason: str | None = None) -> None:
    if obj.status != status:
        old, obj.status = obj.status, status
        obj.status_since = utcnow()
        if obj.id is not None or status in ("down", "warn"):      # not for a new object first seen up
            sev = {"up": "ok", "down": "crit", "warn": "warn"}.get(status, "info")
            text = f"{integ.name}: {kind_label(obj.kind).lower()} {obj.name} is {status}" + (f" (was {old})" if old != "unknown" else "")
            if reason and status in ("down", "warn"):
                text += f": {reason}"
            events.log(s, "integration", text, sev)
    obj.status_reason = reason[:255] if reason else None


def apply_record(s: Session, obj: IntegrationObject, integ: Integration, rec: dict[str, Any], kind: str, ts: datetime) -> None:
    obj.kind = kind
    obj.name = str(rec.get("hostname") or obj.name or obj.external_id)[:255]
    obj.type = (str(rec.get("type") or "") or None) and str(rec["type"])[:40]
    obj.platform = (rec.get("platform") or "")[:255] or None
    obj.ip = rec.get("ip") or None
    obj.detail = (rec.get("detail") or "")[:500] or None
    obj.extra = dict(rec.get("extra") or {})
    site = _site(s, rec.get("site"))
    obj.site_id = site.id if site else (integ.site_id or obj.site_id)
    obj.last_seen = ts
    status = rec.get("status") if rec.get("status") in STATUSES else "unknown"
    set_status(s, obj, integ, status, rec.get("detail") if status in ("down", "warn") else None)


def evaluate(alerter, obj: IntegrationObject, integ: Integration) -> None:
    """The device_down / device_warn rules, applied to an object (keyed object:<id>, no device attached)."""
    ref = f"object:{obj.id}"
    label = f"{obj.name} ({integ.name})"
    alerter.set("device_down", ref, obj.status == "down", f"Down: {label}", obj.status_reason)
    alerter.set("device_warn", ref, obj.status == "warn", f"Problem reported: {label}", obj.status_reason or obj.detail)


def resolve(alerter, obj: IntegrationObject) -> None:
    for key in ("device_down", "device_warn"):
        alerter.set(key, f"object:{obj.id}", False)


# ------------------------------------------------------------------ moving old device rows
def move_device(s: Session, dev: Device, integ: Integration, kind: str, alerter=None) -> IntegrationObject:
    """Turn a device row an integration created for a non-device into an IntegrationObject, keeping its state,
    its alerts (re-keyed to the object) and its event history (unhooked from the device, named in the text)."""
    obj = s.scalar(select(IntegrationObject).where(IntegrationObject.integration_id == integ.id,
                                                   IntegrationObject.external_id == dev.external_id))
    if obj is None:
        obj = IntegrationObject(integration_id=integ.id, external_id=dev.external_id, kind=kind, name=dev.hostname,
                                type=dev.type, platform=dev.platform, ip=dev.ip, site_id=dev.site_id, status=dev.status,
                                status_since=dev.status_since, status_reason=dev.status_reason, detail=dev.detail,
                                extra=dict(dev.extra or {}), last_seen=dev.last_polled, created_at=dev.created_at)
        s.add(obj)
        s.flush()
    new_ref = f"object:{obj.id}"
    for a in s.scalars(select(Alert).where(Alert.device_id == dev.id)):
        old_key = (a.rule_key, a.ref)
        if a.ref == f"device:{dev.id}":
            a.ref = new_ref
        a.device_id = None
        if alerter is not None and old_key in alerter.open:
            alerter.open[(a.rule_key, a.ref)] = alerter.open.pop(old_key)
    for e in s.scalars(select(Event).where(Event.device_id == dev.id)):
        e.device_id = None
        if dev.hostname not in e.message:
            e.message = f"{dev.hostname}: {e.message}"[:500]
    manual = s.scalars(select(Neighbor).where(Neighbor.protocol == "manual",
                                              (Neighbor.device_id == dev.id) | (Neighbor.remote_device_id == dev.id))).all()
    if manual:
        log.warning("%s: %d hand-drawn map link(s) to %s removed with it", integ.name, len(manual), dev.hostname)
    events.log(s, "config", f"{integ.name}: {dev.hostname} is a {kind_label(kind).lower()}, not a device. Moved from Devices "
                            f"to the integration's page" + (f"; {len(manual)} hand-drawn map link(s) to it removed" if manual else ""))
    s.delete(dev)
    s.flush()
    return obj


def detach_device(s: Session, dev: Device, integ: Integration) -> None:
    """A real SNMP/ping device that an object (often a GRE tunnel, matched on its source IP) was merged into:
    keep the device, drop the object's API data from it. The object itself comes back on the next sync."""
    api = (dev.extra or {}).get("api") or {}
    extra = {k: v for k, v in (dev.extra or {}).items() if k != "api"}
    if api.get("detail") and dev.detail == api.get("detail"):
        dev.detail = None
    descr = (dev.sys_descr or "").splitlines()[0][:255] if dev.sys_descr else None
    if dev.platform and dev.platform != descr and ("Zscaler" in dev.platform or "tunnel" in dev.platform.lower()
                                                   or "location" in dev.platform.lower() or "site" in dev.platform.lower()):
        dev.platform = descr
    events.log(s, "config", f"Unlinked from {integ.name} object {dev.external_id}: it is not this device", "info", dev)
    dev.extra, dev.integration_id, dev.external_id = extra, None, None


def reclassify(s: Session) -> dict[str, int]:
    """Move non-device rows out of the devices table. Idempotent; cheap when there is nothing to do."""
    moved = detached = 0
    integs = {i.id: i for i in s.scalars(select(Integration))}
    rows = s.scalars(select(Device).where(Device.integration_id.is_not(None), Device.external_id.is_not(None))).all()
    for dev in rows:
        integ = integs.get(dev.integration_id)
        if integ is None:
            continue
        rec = {"external_id": dev.external_id, "type": dev.type, "extra": dev.extra or {}}
        kind = object_kind(integ.kind, rec)
        if kind is None:
            continue
        if dev.source == integ.kind:
            move_device(s, dev, integ, kind)
            moved += 1
        else:
            detach_device(s, dev, integ)
            detached += 1
    if moved or detached:
        log.info("Moved %d integration objects out of Devices, unlinked %d devices", moved, detached)
    return {"moved": moved, "detached": detached}
