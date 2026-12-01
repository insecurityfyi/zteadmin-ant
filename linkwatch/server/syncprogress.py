"""Live progress of server-side integration syncs, for the progress bar on the integration pages.

Kept in memory in the web process: one entry per integration with the run in progress, or the last run once it has
finished. A collector reports through ``Integration.progress()``: a stage name (``ZIA``, ``Client Connector``...),
optionally how many of the stages are done, and a short detail such as "4,000 devices so far".
"""
from __future__ import annotations

import threading
import time
from typing import Any

_lock = threading.Lock()
_runs: dict[int, dict[str, Any]] = {}


def start(iid: int, label: str = "Starting") -> bool:
    """Claims the integration for a sync. False when one is already running."""
    with _lock:
        cur = _runs.get(iid)
        if cur and cur["running"]:
            return False
        now = time.time()
        _runs[iid] = {"running": True, "started": now, "stage": label, "stage_started": now, "done": None, "total": None,
                      "detail": None, "steps": [], "ok": None, "error": None, "warnings": [], "finished": None,
                      "last": (cur or {}).get("last")}
        return True


def update(iid: int, stage: str | None = None, done: int | None = None, total: int | None = None,
           detail: str | None = None) -> None:
    with _lock:
        run = _runs.get(iid)
        if not run or not run["running"]:
            return
        now = time.time()
        if stage and stage != run["stage"]:
            run["steps"].append({"stage": run["stage"], "seconds": round(now - run["stage_started"], 1)})
            run["stage"], run["stage_started"], run["detail"] = stage, now, None
        if done is not None:
            run["done"] = done
        if total is not None:
            run["total"] = total
        if detail is not None:
            run["detail"] = detail


def finish(iid: int, ok: bool, error: str | None = None, warnings: list[str] | None = None) -> None:
    with _lock:
        run = _runs.get(iid)
        if not run:
            return
        now = time.time()
        run["steps"].append({"stage": run["stage"], "seconds": round(now - run["stage_started"], 1)})
        run.update(running=False, finished=now, ok=ok, error=error, warnings=list(warnings or [])[:20], detail=None)
        if run["total"]:
            run["done"] = run["total"]
        run["last"] = {"seconds": round(now - run["started"], 1), "ok": ok, "finished": now}


def get(iid: int) -> dict[str, Any] | None:
    """A JSON-ready copy, with elapsed seconds and a percentage when the collector gave a total."""
    with _lock:
        run = _runs.get(iid)
        if not run:
            return None
        out = {k: v for k, v in run.items() if k not in ("stage_started",)}
        out["steps"] = [dict(x) for x in run["steps"]]
    now = time.time()
    out["elapsed"] = round((out["finished"] or now) - out["started"], 1)
    out["stage_elapsed"] = round(now - run["stage_started"], 1) if out["running"] else None
    out["percent"] = round(100 * min(out["done"] or 0, out["total"]) / out["total"]) if out["total"] else None
    return out


def running() -> dict[int, dict[str, Any]]:
    with _lock:
        ids = [i for i, r in _runs.items() if r["running"]]
    return {i: r for i in ids if (r := get(i))}


def clear() -> None:
    with _lock:
        _runs.clear()
