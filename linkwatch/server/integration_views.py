"""One page per integration: its sync state, the objects it reports, and the vendor's own telemetry."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from ..integrations import REGISTRY
from .models import Device, Integration, IntegrationObject
from .web import back, render, st

router = APIRouter(include_in_schema=False)
ZSAI_TABS = [("overview", "Overview"), ("devices", "Devices"), ("activity", "AI activity"), ("ai", "AI tools"),
             ("policy", "Policies & enrollment"), ("audit", "Audit log")]
ZSCALER_TABS = [("overview", "Overview"), ("zia", "ZIA"), ("zpa", "ZPA"), ("zdx", "ZDX"), ("zcc", "Client Connector"), ("devgroups", "Device groups"), ("ztb", "Zero Trust Branch"), ("ai", "AI")]


@router.get("/ui/sync/{iid}")
def sync_status(iid: int):
    """Live progress of this integration's sync (or the last one), polled by the progress bar."""
    from . import syncprogress
    return syncprogress.get(iid) or {"running": False}


@router.get("/ui/sync")
def sync_running():
    """Every server-side sync in progress, for the Integrations list."""
    from . import syncprogress
    return {str(i): r for i, r in syncprogress.running().items()}


@router.get("/integrations/{iid}/overview", response_class=HTMLResponse)
def integration_overview(request: Request, iid: int, tab: str = "overview"):
    with st(request).db.session() as s:
        integ = s.get(Integration, iid, options=[selectinload(Integration.poller)])
        if integ is None:
            raise HTTPException(404, "No such integration")
        if integ.kind == "unifi":
            return back(f"/unifi?i={iid}")
        devices = s.scalars(select(Device).where(Device.integration_id == iid)
                            .options(selectinload(Device.site), selectinload(Device.ports), selectinload(Device.poller))
                            .order_by(Device.type, Device.hostname).limit(2000)).all()
        # locations, tunnels, sites, roll-ups: reported by the integration but not devices (see intobjects.py)
        objects = s.scalars(select(IntegrationObject).where(IntegrationObject.integration_id == iid)
                            .options(selectinload(IntegrationObject.site))
                            .order_by(IntegrationObject.kind, IntegrationObject.name).limit(5000)).all()
    data: dict[str, Any] = integ.data or {}
    ts = data.get("ts")
    counts = {k: sum(1 for d in [*devices, *objects] if d.status == k) for k in ("up", "warn", "down", "off", "unknown")}
    from .intobjects import kind_label
    ctx: dict[str, Any] = {"integ": integ, "cls": REGISTRY.get(integ.kind), "data": data, "devices": devices, "counts": counts,
                           "objects": objects, "object_kind_label": kind_label, "total_reported": len(devices) + len(objects),
                           "data_ts": datetime.fromisoformat(ts.rstrip("Z")) if ts else None, "nav_iid": iid,
                           "device_by_ext": {d.external_id: d for d in devices},
                           "snmp_merged": sum(1 for d in devices if d.source in ("snmp", "ping"))}
    if integ.kind == "zscaler":
        products = data.get("products") or {}
        tabs = [(k, label) for k, label in ZSCALER_TABS if k == "overview" or k in products]
        ctx.update(tabs=tabs, tab=tab if tab in dict(tabs) else "overview")
        if ctx["tab"] != "overview":
            ctx["devices"] = [d for d in devices if (d.extra or {}).get("product") == ctx["tab"]]
            ctx["objects"] = [o for o in objects if (o.extra or {}).get("product") == ctx["tab"]]
        if ctx["tab"] == "ai":
            from ..integrations.zscaler_ai_control import ACTIONS as AI_ACTIONS
            me = getattr(request.state, "user", None)
            cfg = st(request).vault.open(integ.config_enc)
            ctx.update(ai_admin=bool(me and me.role == "admin"), ai_control=bool(cfg.get("allow_control")),
                       ai_actions=AI_ACTIONS, ai_scan_key=bool(str(cfg.get("aiguard_api_key") or "").strip()))
    elif integ.kind == "zsai":
        from ..integrations.zsai import ACTIONS as ZSAI_ACTIONS
        products = data.get("products") or {}
        tabs = [(k, label) for k, label in ZSAI_TABS if k == "overview" or k in products]
        me = getattr(request.state, "user", None)
        cfg = st(request).vault.open(integ.config_enc)
        ctx.update(tabs=tabs, tab=tab if tab in dict(tabs) else "overview", zs_admin=bool(me and me.role == "admin"),
                   zs_control=bool(cfg.get("allow_control")), zs_actions=ZSAI_ACTIONS)
        if ctx["tab"] != "overview":
            ctx["devices"] = ctx["objects"] = []
    elif integ.kind == "starlink":
        from ..integrations.starlink import ACTIONS as SL_ACTIONS
        from .starlink import control_problem
        me = getattr(request.state, "user", None)
        cfg = st(request).vault.open(integ.config_enc)
        state = st(request)
        info = {"poller_id": integ.poller_id, "poller_name": integ.poller.name if integ.poller else None,
                "features": list(integ.poller.features or []) if integ.poller else [],
                "connected": bool(integ.poller_id and integ.poller_id in state.hub.conns)}
        ctx.update(sl_admin=bool(me and me.role == "admin"), sl_control=bool(cfg.get("allow_control")),
                   sl_router=bool(str(cfg.get("router_host") or "").strip()), sl_actions=SL_ACTIONS,
                   sl_offline=control_problem(info))
    elif getattr(ctx["cls"], "sse", False):
        cls = ctx["cls"]
        products = data.get("products") or {}
        tabs = [("overview", "Overview")] + [(k, (data.get("labels") or {}).get(k) or cls.tab_label(k)) for k in cls.sections if k in products]
        ctx.update(tabs=tabs, tab=tab if tab in dict(tabs) else "overview", sse=True)
        if ctx["tab"] != "overview":
            ctx["devices"] = [d for d in devices if (d.extra or {}).get("product") == ctx["tab"]]
            ctx["objects"] = [o for o in objects if (o.extra or {}).get("product") == ctx["tab"]]
    return render(request, "integration_view.html", ctx)
