"""Saved, shared and lockable map layouts.

Every map that can be dragged (the network map, and the Layer 2 and Layer 3 maps under it) has one shared layout per
site filter, kept in the database so it looks the same in every browser and on the dashboard widget. Admins arrange
it: dragging a node, Re-arrange, and on the network map a custom label or icon per node. Locking a layout freezes it:
nodes can't be dragged, Re-arrange and Reset are off and the server refuses changes, until an admin unlocks it.
Viewers see the shared layout; when it isn't locked they can drag nodes for themselves, kept in their browser only.
"""
from __future__ import annotations

import math
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import MapLayout, utcnow

MAPS = {"net": "Network map", "l2": "Layer 2 map", "l3": "Layer 3 map"}
# icon choices on the network map, matching the symbols in static/map.js
ICONS = ["Router", "Switch", "Firewall", "Wireless", "Server", "Hypervisor", "Storage", "Printer", "Camera", "Power",
         "Network", "Zscaler"]
MAX_NODES = 5000
MAX_LABEL = 60
MAX_ID = 120
LIMIT = 1_000_000


class Locked(Exception):
    """The layout is locked; unlock it first."""


def _key(map_: str, site: str | None) -> tuple[str, str]:
    if map_ not in MAPS:
        raise ValueError("unknown map")
    return map_, str(site or "")[:120]


def get(s: Session, map_: str, site: str | None) -> MapLayout | None:
    m, st = _key(map_, site)
    return s.scalar(select(MapLayout).where(MapLayout.map == m, MapLayout.site == st))


def _row(s: Session, map_: str, site: str | None) -> MapLayout:
    row = get(s, map_, site)
    if row is None:
        m, st = _key(map_, site)
        row = MapLayout(map=m, site=st, data={}, locked=False)
        s.add(row)
    return row


def for_client(s: Session, map_: str, site: str | None, user: Any = None) -> dict:
    """What the map's script needs: the saved layout, whether it's locked, and whether this user may change it."""
    row = get(s, map_, site)
    d = (row.data if row else None) or {}
    return {"map": map_, "site": str(site or ""), "pos": d.get("pos") or {}, "labels": d.get("labels") or {},
            "icons": d.get("icons") or {}, "locked": bool(row and row.locked),
            "locked_by": row.locked_by if row and row.locked else None,
            "locked_at": row.locked_at.isoformat() + "Z" if row and row.locked and row.locked_at else None,
            "updated_by": row.updated_by if row else None,
            "can_edit": getattr(user, "role", None) == "admin"}


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return max(-LIMIT, min(LIMIT, round(f))) if math.isfinite(f) else None


def clean_pos(raw: Any) -> dict[str, list[float]]:
    out: dict[str, list[float]] = {}
    if not isinstance(raw, dict):
        return out
    for k, v in list(raw.items())[:MAX_NODES]:
        if not isinstance(v, (list, tuple)) or len(v) != 2:
            continue
        x, y = _num(v[0]), _num(v[1])
        if x is not None and y is not None:
            out[str(k)[:MAX_ID]] = [x, y]
    return out


def _clean_map(raw: Any, ok) -> dict[str, str | None]:
    """{id: value} where None (or "") clears that node's customisation."""
    out: dict[str, str | None] = {}
    if not isinstance(raw, dict):
        return out
    for k, v in list(raw.items())[:MAX_NODES]:
        v = None if v is None else str(v).strip()
        out[str(k)[:MAX_ID]] = ok(v) if v else None
    return out


def update(s: Session, map_: str, site: str | None, who: str, pos: Any = None, replace: bool = False,
           labels: Any = None, icons: Any = None) -> MapLayout:
    row = _row(s, map_, site)
    if row.locked:
        raise Locked()
    d = dict(row.data or {})
    if pos is not None:
        new = clean_pos(pos)
        d["pos"] = new if replace else {**(d.get("pos") or {}), **new}
    if map_ == "net":
        for field, raw, ok in (("labels", labels, lambda v: v[:MAX_LABEL]),
                               ("icons", icons, lambda v: v if v in ICONS else None)):
            if raw is None:
                continue
            cur = dict(d.get(field) or {})
            for k, v in _clean_map(raw, ok).items():
                if v:
                    cur[k] = v
                else:
                    cur.pop(k, None)
            d[field] = cur
    row.data = d
    row.updated_by, row.updated_at = who[:64], utcnow()
    return row


def set_locked(s: Session, map_: str, site: str | None, who: str, locked: bool) -> MapLayout:
    row = _row(s, map_, site)
    row.locked = bool(locked)
    row.locked_by, row.locked_at = (who[:64], utcnow()) if locked else (None, None)
    return row


def reset(s: Session, map_: str, site: str | None) -> None:
    """Forget the saved positions, labels and icons, so the map lays itself out again."""
    row = get(s, map_, site)
    if row is None:
        return
    if row.locked:
        raise Locked()
    s.delete(row)


def describe(map_: str, site: str | None) -> str:
    return MAPS.get(map_, "Map") + (f" ({site})" if site else "")
