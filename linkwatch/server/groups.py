"""Poller groups: high availability for pollers.

Two or three pollers at a site go into a group, and devices (and poller-run integrations such as UniFi, Proxmox or
Synology) are assigned to the group instead of to one poller. ``Device.poller_id`` and ``Integration.poller_id`` then
hold the member doing the work right now, and this module chooses it:

* The group's devices are shared out evenly across its members.
* A member that has been gone longer than the group's failover time (90 s by default) loses its devices and local
  APIs to the members that are connected. The move is written to the event log, the "Poller group failover" alert
  opens, and the members that took devices over poll them straight away instead of waiting for their next cycle.
* When it comes back it gets its share of devices again and the alert clears. Local APIs stay where they are.

Everything that works off ``poller_id`` follows along by itself: SSH and remote desktop to a device, Poll now, custom
OID tests, Proxmox and Synology actions. Things tied to one box stay pinned to that box: path probes (measured from
that poller), speed tests (that box's WAN interfaces), discovery scans and the SSH/RDP box on the Pollers page.
"""
from __future__ import annotations

import asyncio
import logging
import math
from collections import defaultdict
from dataclasses import dataclass, field

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import events
from .alerts import Alerter
from .models import Device, Integration, Poller, PollerGroup

log = logging.getLogger("linkwatch.groups")

DEFAULT_FAILOVER = 90
MIN_FAILOVER, MAX_FAILOVER = 30, 3600
WATCH_EVERY = 15          # seconds between checks, so a failover happens within failover time + 15 s


def failover_seconds(raw) -> int:
    try:
        return min(MAX_FAILOVER, max(MIN_FAILOVER, int(raw)))
    except (TypeError, ValueError):
        return DEFAULT_FAILOVER


def members(s: Session, group_id: int) -> list[Poller]:
    return list(s.scalars(select(Poller).where(Poller.group_id == group_id, Poller.revoked.is_(False)).order_by(Poller.id)))


def parse_target(s: Session, raw) -> tuple[int | None, int | None]:
    """A poller choice from a form: "<poller id>" or "g:<group id>". Returns (poller_id, group_id)."""
    raw = str(raw or "").strip()
    if raw.startswith("g:") and raw[2:].isdigit():
        g = s.get(PollerGroup, int(raw[2:]))
        return (None, g.id) if g else (None, None)
    if raw.isdigit() and s.get(Poller, int(raw)) is not None:
        return int(raw), None
    return None, None


def pick(s: Session, hub, group_id: int) -> int | None:
    """The member a newly assigned device should start on: the connected one with the fewest devices, else any."""
    ms = members(s, group_id)
    if not ms:
        return None
    live = [p for p in ms if p.id in hub.conns] or ms
    load = dict(s.execute(select(Device.poller_id, func.count(Device.id))
                          .where(Device.poller_id.in_([p.id for p in live])).group_by(Device.poller_id)).all())
    return min(live, key=lambda p: (load.get(p.id, 0), p.id)).id


def assign(s: Session, hub, obj: Device | Integration, raw) -> str | None:
    """Apply a poller choice from a form to a device or integration. Returns an error message, or None."""
    pid, gid = parse_target(s, raw)
    if gid:
        if obj.group_id != gid or obj.poller_id not in {p.id for p in members(s, gid)}:
            obj.poller_id = pick(s, hub, gid)
        obj.group_id = gid
        if obj.poller_id is None:
            return "That poller group has no pollers yet. Add pollers to it on the Pollers page first."
        return None
    obj.group_id, obj.poller_id = None, pid
    return None


def choice(obj) -> str:
    """The form value for a device's or integration's current assignment."""
    if obj is None:
        return ""
    return f"g:{obj.group_id}" if obj.group_id else str(obj.poller_id or "")


def _supports(p: Poller, kind: str) -> bool:
    return bool(p.integrations) and kind in p.integrations


@dataclass
class Result:
    failed: list[Poller] = field(default_factory=list)       # gone longer than the failover time
    live: list[Poller] = field(default_factory=list)         # connected now
    moves: list[tuple[str, object, int | None, int]] = field(default_factory=list)   # (kind, obj, from, to)
    poll_now: dict[int, list[int]] = field(default_factory=lambda: defaultdict(list))  # poller -> device ids to poll
    devices: int = 0
    integrations: int = 0

    @property
    def changed(self) -> set[int]:
        return {x for _, _, a, b in self.moves for x in (a, b) if x}


def rebalance(s: Session, hub, group: PollerGroup) -> Result:
    """Share the group's devices across its healthy members and move work off members that are gone."""
    ms = members(s, group.id)
    by_id = {p.id: p for p in ms}
    grace = failover_seconds(group.failover_s)
    r = Result()
    r.failed = [p for p in ms if hub.down_for(p.id) > grace]
    failed_ids = {p.id for p in r.failed}
    keepers = [p.id for p in ms if p.id not in failed_ids]       # connected, or gone for less than the failover time
    targets = [p.id for p in ms if p.id in hub.conns]            # only connected members take on more work
    r.live = [by_id[i] for i in targets]

    devs = list(s.scalars(select(Device).where(Device.group_id == group.id).order_by(Device.id)))
    integs = list(s.scalars(select(Integration).where(Integration.group_id == group.id).order_by(Integration.id)))
    r.devices, r.integrations = len(devs), len(integs)
    if not targets:
        return r       # nobody to move anything to; the poller offline alerts cover this

    active = [d for d in devs if not d.disabled]
    share = math.ceil(len(active) / len(keepers))
    counts: dict[int, int] = defaultdict(int)
    pending = []
    for d in active:
        if d.poller_id in keepers and counts[d.poller_id] < share:
            counts[d.poller_id] += 1
        else:
            pending.append(d)
    for d in pending:
        new = min(targets, key=lambda p: (counts[p], p))
        counts[new] += 1
        r.moves.append(("device", d, d.poller_id, new))
        r.poll_now[new].append(d.id)
        d.poller_id = new
    for d in devs:
        if d.disabled and d.poller_id not in by_id:
            d.poller_id = targets[0]     # not polled, but keep it pointing at a member

    icounts: dict[int, int] = defaultdict(int)
    for i in integs:
        if i.poller_id:
            icounts[i.poller_id] += 1
    for i in integs:
        able = [p for p in targets if _supports(by_id[p], i.kind)]
        if i.poller_id in keepers and (_supports(by_id[i.poller_id], i.kind) or not able):
            continue
        cands = able or targets
        new = min(cands, key=lambda p: (icounts[p], p))
        if new == i.poller_id:
            continue
        if i.poller_id:
            icounts[i.poller_id] -= 1
        icounts[new] += 1
        r.moves.append(("integration", i, i.poller_id, new))
        i.poller_id = new
    return r


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _what(moves) -> str:
    nd = sum(1 for k, *_ in moves if k == "device")
    ni = sum(1 for k, *_ in moves if k == "integration")
    parts = ([_count(nd, "device", "devices")] if nd else []) + ([_count(ni, "local API", "local APIs")] if ni else [])
    return " and ".join(parts)


def _dest(moves, names: dict[int, str]) -> str:
    to: dict[int, int] = defaultdict(int)
    for _, _, _, b in moves:
        to[b] += 1
    if len(to) == 1:
        return names.get(next(iter(to)), "?")
    return ", ".join(f"{names.get(p, '?')} ({n})" for p, n in sorted(to.items(), key=lambda x: names.get(x[0], "")))


def describe(group: PollerGroup, r: Result, names: dict[int, str], was_failed: set[int]) -> list[tuple[str, str]]:
    """Event log lines (message, severity) for what this check changed."""
    out: list[tuple[str, str]] = []
    failed_ids = {p.id for p in r.failed}
    grace = failover_seconds(group.failover_s)
    for p in r.failed:
        if p.id not in was_failed:
            if r.live:
                out.append((f"Poller group {group.name}: {p.name} has been offline for over {grace} s; its work moves to "
                            f"{', '.join(x.name for x in r.live)}", "warn"))
            else:
                out.append((f"Poller group {group.name}: {p.name} has been offline for over {grace} s and no other "
                            "member is connected, so the group's devices are not being polled", "crit"))
    for pid in was_failed - failed_ids:
        if pid in names:
            out.append((f"Poller group {group.name}: {names[pid]} is back and takes its share of devices again", "ok"))
    failover = [m for m in r.moves if m[2] in failed_ids]
    orphans = [m for m in r.moves if m[2] not in failed_ids and m[2] not in names]
    balance = [m for m in r.moves if m[2] not in failed_ids and m[2] in names]
    if failover:
        src = sorted({names[m[2]] for m in failover})
        out.append((f"Poller group {group.name}: moved {_what(failover)} from {', '.join(src)} to {_dest(failover, names)}",
                    "warn"))
    if orphans:
        out.append((f"Poller group {group.name}: assigned {_what(orphans)} that had no poller in the group to "
                    f"{_dest(orphans, names)}", "info"))
    if balance:
        out.append((f"Poller group {group.name}: moved {_what(balance)} to {_dest(balance, names)} to even out the load",
                    "info"))
    return out


def check_groups(app_state, only: int | None = None) -> None:
    """Re-share every poller group (or just one), log what moved, set the failover alert and push new config."""
    hub = app_state.hub
    down: dict[int, set[int]] = hub.group_failed
    results: list[Result] = []
    with app_state.db.session() as s:
        alerter = Alerter(s)
        names = {p.id: p.name for p in s.scalars(select(Poller))}
        q = select(PollerGroup).order_by(PollerGroup.id)
        if only:
            q = q.where(PollerGroup.id == only)
        for g in s.scalars(q):
            r = rebalance(s, hub, g)
            results.append(r)
            for msg, sev in describe(g, r, names, down.get(g.id, set())):
                events.log(s, "poller", msg, sev)
                log.info(msg)
            down[g.id] = {p.id for p in r.failed}
            busy = r.devices or r.integrations
            if r.failed and busy:
                gone = ", ".join(p.name for p in r.failed)
                detail = (f"{gone} offline; {', '.join(p.name for p in r.live)} carry the group's work" if r.live else
                          f"{gone} offline and no other member is connected, so the group's devices aren't being polled")
            else:
                detail = None
            alerter.set("poller_group_failover", f"group:{g.id}", bool(r.failed and busy),
                        f"Poller group failover: {g.name}", detail)
    app_state.notifier.dispatch(alerter.events)
    for r in results:
        for pid in r.changed:
            hub.push_config_soon(pid, poll_now=r.poll_now.get(pid))


def resolve_alert(s: Session, group_id: int) -> None:
    """Close the failover alert of a group that is being deleted."""
    Alerter(s).set("poller_group_failover", f"group:{group_id}", False)


async def watch(app_state) -> None:
    """Background loop: notice members that stopped checking in and move their work."""
    while True:
        try:
            await asyncio.to_thread(check_groups, app_state)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Poller group check failed")
        await asyncio.sleep(WATCH_EVERY)
