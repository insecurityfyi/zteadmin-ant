"""How the assistant learns from VisCon1's telemetry, without retraining the model.

Three layers, all stored in VisCon1's own database and all visible on Assistant > Insights:

* **Baselines** (computed, no model): each path probe's normal latency and loss from each poller, by hour of day,
  each device's normal latency, CPU and memory, and each ISP's normal speed test results, from the last 14 days
  (30 for speed tests). The assistant reads them with the ``learned_baselines`` lookup, and the digests compare
  new telemetry against them.
* **Digests** (written by the model): every hour, the alerts, events, path probe deviations, route changes, speed test
  results and integration failures since the last digest are gathered (after secret redaction) and the model writes
  a short summary. A quiet hour is recorded without calling the model. Once a day the hourly digests are rolled up
  into a daily digest, and the model may propose up to three **lessons**: recurring patterns worth remembering
  ("Atlanta latency rises every weekday 09:00-11:00 UTC"). A lesson found again on later days is counted, not
  duplicated. Lessons stay *proposed* until an admin confirms or rejects them; confirmed ones are put in front of
  the model on every question.
* **Memory**: notes people add ("remember this"), answers someone marked helpful, digests and lessons are all
  searchable by the model with the ``search_memory`` lookup.

The digest job pauses while the server is busy (load above its CPU count) or a question is being answered, so a
model running on vc1 itself never competes with VisCon1 for long.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import statistics
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session, selectinload

from .assistant_tools import Context, _int, _ts, find_device, find_probe, tool
from .models import (Alert, AssistantNote, AssistantQuery, Device, DeviceMetric, Event, Integration, PathProbe,
                     PathResult, Poller, SpeedTest, utcnow)

log = logging.getLogger("linkwatch.assistant")
BASELINE_DAYS = 14


# ------------------------------------------------------------------ baselines
def _pct(vals: list[float], q: float) -> float | None:
    if not vals:
        return None
    vals = sorted(vals)
    k = (len(vals) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(vals) - 1)
    return vals[lo] + (vals[hi] - vals[lo]) * (k - lo)


def probe_baseline(s: Session, probe_id: int, poller_id: int, days: int = BASELINE_DAYS) -> dict[str, Any] | None:
    rows = s.execute(select(PathResult.ts, PathResult.avg_ms, PathResult.loss_pct, PathResult.jitter_ms)
                     .where(PathResult.probe_id == probe_id, PathResult.poller_id == poller_id, PathResult.ok.is_(True),
                            PathResult.reached.is_(True), PathResult.ts >= utcnow() - timedelta(days=days))).all()
    lat = [r.avg_ms for r in rows if r.avg_ms is not None]
    if len(lat) < 6:
        return None
    by_hour: dict[int, list[float]] = {}
    for r in rows:
        if r.avg_ms is not None:
            by_hour.setdefault(r.ts.hour, []).append(r.avg_ms)
    loss = [r.loss_pct for r in rows if r.loss_pct is not None]
    jit = [r.jitter_ms for r in rows if r.jitter_ms is not None]
    return {"runs": len(rows), "days": days, "median_ms": statistics.median(lat), "p90_ms": _pct(lat, 0.9),
            "p10_ms": _pct(lat, 0.1), "typical_loss_pct": statistics.median(loss) if loss else None,
            "p90_loss_pct": _pct(loss, 0.9), "median_jitter_ms": statistics.median(jit) if jit else None,
            "by_hour_utc": {h: round(statistics.median(v), 1) for h, v in sorted(by_hour.items()) if len(v) >= 3}}


def expected_ms(base: dict[str, Any], hour: int) -> float:
    return base["by_hour_utc"].get(hour) or base["median_ms"]


def device_baseline(s: Session, device_id: int, days: int = BASELINE_DAYS) -> dict[str, Any] | None:
    rows = s.execute(select(DeviceMetric.ping_ms, DeviceMetric.loss_pct, DeviceMetric.cpu, DeviceMetric.mem)
                     .where(DeviceMetric.device_id == device_id, DeviceMetric.ts >= utcnow() - timedelta(days=days))).all()
    if len(rows) < 6:
        return None
    out: dict[str, Any] = {"samples": len(rows), "days": days}
    for attr in ("ping_ms", "loss_pct", "cpu", "mem"):
        vals = [getattr(r, attr) for r in rows if getattr(r, attr) is not None]
        if vals:
            out[attr] = {"median": statistics.median(vals), "p90": _pct(vals, 0.9), "max": max(vals)}
    return out


def isp_baselines(s: Session, days: int = 30) -> dict[str, dict[str, Any]]:
    rows = s.execute(select(SpeedTest.isp, SpeedTest.download_mbps, SpeedTest.upload_mbps, SpeedTest.ping_ms)
                     .where(SpeedTest.ok.is_(True), SpeedTest.ts >= utcnow() - timedelta(days=days))).all()
    by: dict[str, list] = {}
    for r in rows:
        by.setdefault(r.isp or "Unknown", []).append(r)
    out = {}
    for isp, rs in by.items():
        if len(rs) < 3:
            continue
        d = [r.download_mbps for r in rs if r.download_mbps is not None]
        u = [r.upload_mbps for r in rs if r.upload_mbps is not None]
        p = [r.ping_ms for r in rs if r.ping_ms is not None]
        out[isp] = {"tests": len(rs), "days": days, "median_down_mbps": statistics.median(d) if d else None,
                    "p10_down_mbps": _pct(d, 0.1), "median_up_mbps": statistics.median(u) if u else None,
                    "median_ping_ms": statistics.median(p) if p else None}
    return out


@tool("learned_baselines", "What is normal, learned from history: a path probe's usual latency (by hour of day, UTC), "
      "loss and jitter from each poller; a device's usual latency, CPU and memory; or every ISP's usual speed test "
      "results. Use it to tell whether a number is unusual.",
      {"probe": {"type": "string", "description": "Path probe id, name or target"},
       "device": {"type": "string", "description": "Device id, name or IP"},
       "isp": {"type": "string", "description": "ISP name, or 'all'"}})
def learned_baselines(s: Session, ctx: Context, probe: str = "", device: str = "", isp: str = "") -> dict[str, Any]:
    if probe:
        p, cands = find_probe(s, probe)
        if p is None:
            return {"error": f"No single path probe matches {probe!r}.", "candidates": [c.name for c in cands]}
        names = dict(s.execute(select(Poller.id, Poller.name)).all())
        out = {"probe": p.name, "url": f"/probes/{p.id}", "from_pollers": []}
        for pid in p.poller_ids or []:
            out["from_pollers"].append({"poller": names.get(pid, f"#{pid}"),
                                        "baseline": probe_baseline(s, p.id, pid) or "not enough history yet"})
        return out
    if device:
        d, cands = find_device(s, device)
        if d is None:
            return {"error": f"No single device matches {device!r}.", "candidates": [c.hostname for c in cands]}
        return {"device": d.hostname, "url": f"/devices/{d.id}", "baseline": device_baseline(s, d.id) or "not enough history yet"}
    found = isp_baselines(s)
    if isp and isp.lower() != "all":
        found = {k: v for k, v in found.items() if isp.lower() in k.lower()}
    return {"isps": found, "url": "/speedtests"}


# ------------------------------------------------------------------ memory
STOP = set("the a an and or of to in on for is are was were be it this that with at by from as how why what when "
           "which who did does do any all there their our your my me we you they them has have had not no".split())


def _tokens(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9][a-z0-9._:-]{1,}", (text or "").lower()) if w not in STOP and len(w) > 2]


def search_notes(s: Session, query: str, kind: str = "", limit: int = 8) -> list[AssistantNote]:
    words = _tokens(query)
    q = select(AssistantNote).where(AssistantNote.status != "rejected")
    if kind:
        q = q.where(AssistantNote.kind == kind)
    rows = s.scalars(q.order_by(AssistantNote.created_at.desc()).limit(3000)).all()
    if not words:
        return list(rows[:limit])
    now = utcnow()
    scored = []
    for n in rows:
        title, body, subj = n.title.lower(), n.body.lower(), (n.subject or "").lower()
        score = sum(title.count(w) * 3 + subj.count(w) * 3 + min(body.count(w), 5) for w in words)
        if not score:
            continue
        weight = {"lesson": 1.6 if n.status == "confirmed" else 1.2, "note": 1.5, "finding": 1.3, "digest_day": 1.1}.get(n.kind, 1.0)
        age_days = (now - n.created_at).total_seconds() / 86400
        scored.append((score * weight / (1 + age_days / 30), n))
    return [n for _, n in sorted(scored, key=lambda x: -x[0])[:limit]]


def _note_row(n: AssistantNote) -> dict[str, Any]:
    return {"kind": n.kind, "status": n.status if n.kind == "lesson" else None, "title": n.title, "text": n.body[:1200],
            "subject": n.subject, "written": _ts(n.created_at), "by": n.author or "automatic",
            "period": [_ts(n.period_start), _ts(n.period_end)] if n.period_start else None,
            "seen_days": n.seen if n.kind == "lesson" else None}


@tool("search_memory", "Search what has been learned and remembered: hourly and daily digests of past telemetry, lessons "
      "(recurring patterns; confirmed ones were checked by an admin), notes people asked to remember, and answers "
      "marked helpful. Use it for history ('has this happened before?') and for local knowledge (which ISP a site "
      "uses, planned work).",
      {"query": {"type": "string", "description": "Words to look for, e.g. a site, probe, device or ISP name"},
       "kind": {"type": "string", "description": "Only digest_hour, digest_day, lesson, note or finding"},
       "limit": {"type": "integer"}})
def search_memory(s: Session, ctx: Context, query: str = "", kind: str = "", limit: int = 8) -> dict[str, Any]:
    found = search_notes(s, query, kind, _int(limit, 8, 1, 15))
    return {"results": [_note_row(n) for n in found], "url": "/assistant/insights"}


def prompt_context(s: Session) -> str:
    """Confirmed lessons, people's notes and the latest daily digest, for the system prompt."""
    parts = []
    lessons = s.scalars(select(AssistantNote).where(AssistantNote.kind == "lesson", AssistantNote.status == "confirmed")
                        .order_by(AssistantNote.seen.desc(), AssistantNote.updated_at.desc()).limit(15)).all()
    if lessons:
        parts.append("Confirmed lessons about this network:\n" + "\n".join(
            f"- {n.body}" + (f" ({n.subject})" if n.subject else "") for n in lessons))
    notes = s.scalars(select(AssistantNote).where(AssistantNote.kind == "note", AssistantNote.status == "active")
                      .order_by(AssistantNote.created_at.desc()).limit(15)).all()
    if notes:
        parts.append("Notes people asked you to remember:\n" + "\n".join(
            f"- {n.title}: {n.body[:300]}" if n.body and n.body != n.title else f"- {n.title}" for n in notes))
    day = s.scalars(select(AssistantNote).where(AssistantNote.kind == "digest_day").order_by(AssistantNote.created_at.desc())
                    .limit(1)).first()
    if day:
        parts.append(f"Latest daily digest ({_ts(day.period_start)} to {_ts(day.period_end)}):\n{day.body[:1500]}")
    return ("\n\n".join(parts) + "\n") if parts else ""


def add_note(s: Session, title: str, body: str, author: str | None, kind: str = "note", subject: str | None = None) -> AssistantNote:
    n = AssistantNote(kind=kind, status="active", title=title.strip()[:200] or "Note", body=(body or title).strip()[:8000],
                      subject=(subject or "").strip()[:120] or None, author=author)
    s.add(n)
    s.flush()
    return n


# ------------------------------------------------------------------ digests
def gather(s: Session, start: datetime, end: datetime) -> dict[str, Any]:
    """The telemetry worth summarising between start and end, compared against the baselines."""
    facts: dict[str, Any] = {"from": _ts(start), "to": _ts(end)}
    opened = s.scalars(select(Alert).options(selectinload(Alert.device))
                       .where(Alert.opened_at >= start, Alert.opened_at < end).order_by(Alert.opened_at)).all()
    if opened:
        facts["alerts_opened"] = [{"at": _ts(a.opened_at), "severity": a.severity, "title": a.title,
                                   "device": a.device.hostname if a.device else None, "state_now": a.state} for a in opened[:30]]
    resolved = s.scalar(select(func.count(Alert.id)).where(Alert.resolved_at >= start, Alert.resolved_at < end)) or 0
    if resolved:
        facts["alerts_resolved"] = resolved
    facts["alerts_open_now"] = s.scalar(select(func.count(Alert.id)).where(Alert.state == "open")) or 0
    ev = s.scalars(select(Event).options(selectinload(Event.device)).where(Event.at >= start, Event.at < end)
                   .order_by(Event.at)).all()
    if ev:
        counts: dict[str, int] = {}
        for e in ev:
            counts[f"{e.kind}/{e.severity}"] = counts.get(f"{e.kind}/{e.severity}", 0) + 1
        facts["event_counts"] = counts
        notable = [e for e in ev if e.severity in ("warn", "crit") or e.kind in ("device", "poller", "integration")]
        if notable:
            facts["notable_events"] = [{"at": _ts(e.at), "kind": e.kind, "severity": e.severity, "message": e.message,
                                        "device": e.device.hostname if e.device else None} for e in notable[-25:]]
    names = dict(s.execute(select(Poller.id, Poller.name)).all())
    deviations, changes = [], []
    for p in s.scalars(select(PathProbe).where(PathProbe.enabled.is_(True))):
        for pid in p.poller_ids or []:
            rows = s.scalars(select(PathResult).where(PathResult.probe_id == p.id, PathResult.poller_id == pid,
                                                      PathResult.ts >= start, PathResult.ts < end).order_by(PathResult.ts)).all()
            if not rows:
                continue
            base = probe_baseline(s, p.id, pid)
            label = f"{p.name} from {names.get(pid, pid)}"
            failed = [r for r in rows if not r.ok or not r.reached]
            lat = [r.avg_ms for r in rows if r.ok and r.reached and r.avg_ms is not None]
            loss = [r.loss_pct for r in rows if r.ok and r.loss_pct is not None]
            item: dict[str, Any] = {"probe": label, "runs": len(rows)}
            unusual = False
            if failed:
                item["failed_runs"] = len(failed)
                unusual = True
            if lat:
                item["avg_ms"] = round(sum(lat) / len(lat), 1)
                item["max_ms"] = round(max(lat), 1)
                if base:
                    exp = expected_ms(base, rows[-1].ts.hour)
                    item["normal_ms"] = round(exp, 1)
                    if item["avg_ms"] > max(exp * 1.5, exp + 20) or item["max_ms"] > max(base["p90_ms"] * 2, exp + 60):
                        unusual = True
            if loss:
                item["avg_loss_pct"] = round(sum(loss) / len(loss), 1)
                typical = (base or {}).get("p90_loss_pct") or 0
                if item["avg_loss_pct"] > typical + 2:
                    unusual = True
            if unusual:
                deviations.append(item)
            for r in rows:
                if r.changed:
                    changes.append({"probe": label, "at": _ts(r.ts), "change": r.changed, "networks": r.asns})
    if deviations:
        facts["path_deviations"] = deviations[:20]
    if changes:
        facts["route_changes"] = changes[:20]
    tests = s.scalars(select(SpeedTest).where(SpeedTest.ts >= start, SpeedTest.ts < end).order_by(SpeedTest.ts)).all()
    if tests:
        bases = isp_baselines(s)
        out = []
        for t in tests:
            b = bases.get(t.isp or "Unknown") or {}
            slow = t.ok and b.get("median_down_mbps") and (t.download_mbps or 0) < 0.6 * b["median_down_mbps"]
            out.append({"at": _ts(t.ts), "isp": t.isp, "poller": names.get(t.poller_id), "ok": t.ok, "error": t.error,
                        "down_mbps": t.download_mbps, "up_mbps": t.upload_mbps, "ping_ms": t.ping_ms,
                        "normal_down_mbps": b.get("median_down_mbps"), "unusually_slow": bool(slow) or None})
        facts["speed_tests"] = out[:15]
    bad = s.scalars(select(Integration).where(Integration.enabled.is_(True), Integration.status.in_(("error", "partial")))).all()
    if bad:
        facts["integrations_failing"] = [{"name": i.name, "kind": i.kind, "status": i.status,
                                          "error": (i.last_error or "")[:200]} for i in bad]
    down = s.scalars(select(Device).where(Device.status == "down", Device.disabled.is_(False))).all()
    if down:
        facts["devices_down_now"] = [{"name": d.hostname, "since": _ts(d.status_since), "reason": d.status_reason} for d in down[:20]]
    return facts


def notable(facts: dict[str, Any]) -> bool:
    return any(facts.get(k) for k in ("alerts_opened", "notable_events", "path_deviations", "route_changes",
                                      "integrations_failing")) or any(t.get("unusually_slow") or not t.get("ok")
                                                                      for t in facts.get("speed_tests") or [])


def quiet_text(facts: dict[str, Any]) -> str:
    bits = ["Quiet: no new alerts, no unusual path latency or loss, no route changes."]
    if facts.get("alerts_open_now"):
        bits.append(f"{facts['alerts_open_now']} alert(s) still open from before.")
    if facts.get("speed_tests"):
        bits.append(f"{len(facts['speed_tests'])} speed test(s), all normal.")
    if facts.get("devices_down_now"):
        bits.append("Still down: " + ", ".join(d["name"] for d in facts["devices_down_now"][:8]) + ".")
    return " ".join(bits)


HOUR_PROMPT = """You write short digests of network monitoring telemetry for network engineers. Use only the facts \
given. Write 2 to 6 bullet points, most important first: what went wrong or changed, where (probe, device, ISP), the \
numbers compared with normal, and whether it has recovered. Mention when something repeats an earlier digest. No \
introduction, no advice unless the facts clearly point at a cause."""

DAY_PROMPT = """You write the daily digest of network monitoring telemetry for network engineers, from the day's \
hourly digests and statistics. Use only what is given.

Reply in exactly this format:
SUMMARY:
- 3 to 8 bullet points: the day's incidents and changes, with times (UTC) and numbers compared with normal.
LESSONS:
- subject | lesson
Up to 3 lessons: recurring patterns or durable facts worth remembering for future troubleshooting, each tied to a \
subject such as "probe:Atlanta office", "isp:Brightspeed" or "device:atl-fw1". Only patterns supported by the data, \
for example something that happened at the same time on several days. Write "- none" if there are none."""


async def _complete(settings, system: str, user: str, client: httpx.AsyncClient | None = None) -> tuple[str, int, int]:
    from .assistant import chat
    own = client is None
    client = client or httpx.AsyncClient(timeout=max(settings.timeout_s, 300), verify=settings.verify_tls)
    try:
        reply = await chat(settings, [{"role": "system", "content": system}, {"role": "user", "content": user}], None, client)
    finally:
        if own:
            await client.aclose()
    return reply["content"], reply["prompt_tokens"] or 0, reply["completion_tokens"] or 0


def busy(state) -> str | None:
    """Why not to run a digest now, or None."""
    try:
        load = os.getloadavg()[0]
        if load > (os.cpu_count() or 1):
            return f"server busy (load {load:.1f})"
    except OSError:
        pass
    with state.db.session() as s:
        if s.scalar(select(func.count(AssistantQuery.id)).where(AssistantQuery.state == "running",
                                                                AssistantQuery.at >= utcnow() - timedelta(minutes=15))):
            return "a question is being answered"
    return None


def _redactor(state, settings):
    from .assistant import Redactor, known_secrets
    with state.db.session() as s:
        return Redactor(known_secrets(s, state.vault, settings))


async def hourly(state, settings, start: datetime, end: datetime, client=None) -> AssistantNote:
    def collect():
        with state.db.session() as s:
            facts = gather(s, start, end)
            prev = s.scalars(select(AssistantNote).where(AssistantNote.kind == "digest_hour")
                             .order_by(AssistantNote.period_end.desc()).limit(2)).all()
            return facts, [p.body for p in prev]
    facts, prev = await asyncio.to_thread(collect)
    red = _redactor(state, settings)
    facts = red.data(facts)
    model, text = None, quiet_text(facts)
    if notable(facts):
        user = ("Earlier digests:\n" + "\n---\n".join(prev) + "\n\n" if prev else "") + \
            "Telemetry:\n" + json.dumps(facts, default=str, ensure_ascii=False)
        text, _, _ = await _complete(settings, HOUR_PROMPT, red.text(user), client)
        text = red.text(text.strip()) or quiet_text(facts)
        model = settings.model
    return await asyncio.to_thread(_store, state, "digest_hour", f"Digest {start:%Y-%m-%d %H:%M}–{end:%H:%M} UTC",
                                   text, start, end, facts, model)


def _store(state, kind, title, body, start, end, facts, model) -> AssistantNote:
    with state.db.session() as s:
        n = AssistantNote(kind=kind, status="active", title=title, body=body, period_start=start, period_end=end,
                          facts=facts, model=model)
        s.add(n)
        s.flush()
        s.expunge(n)
        return n


LESSON_LINE = re.compile(r"^\s*[-*•]\s*(.+?)\s*\|\s*(.+?)\s*$")


def parse_day(text: str) -> tuple[str, list[tuple[str, str]]]:
    m = re.search(r"SUMMARY:\s*(.*?)(?:\n\s*LESSONS:\s*(.*))?$", text, re.S | re.I)
    if not m:
        return text.strip(), []
    summary, lessons_text = m.group(1).strip(), m.group(2) or ""
    lessons = []
    for line in lessons_text.splitlines():
        lm = LESSON_LINE.match(line)
        if lm and lm.group(2).lower() not in ("none", "-"):
            lessons.append((lm.group(1)[:120], lm.group(2)[:500]))
    return summary, lessons[:3]


def _similar(a: str, b: str) -> bool:
    ta, tb = set(_tokens(a)), set(_tokens(b))
    return bool(ta and tb) and len(ta & tb) / len(ta | tb) >= 0.6


def record_lessons(s: Session, lessons: list[tuple[str, str]], model: str | None) -> list[AssistantNote]:
    out = []
    existing = s.scalars(select(AssistantNote).where(AssistantNote.kind == "lesson")).all()
    for subject, text in lessons:
        same = next((n for n in existing if (n.subject or "") == subject and _similar(n.body, text)) or
                    (n for n in existing if _similar(n.body, text)), None)
        if same is not None:
            if same.status != "rejected":
                same.seen += 1
                same.updated_at = utcnow()
            out.append(same)
            continue
        n = AssistantNote(kind="lesson", status="proposed", title=text[:200], body=text, subject=subject, model=model)
        s.add(n)
        existing.append(n)
        out.append(n)
    s.flush()
    return out


async def daily(state, settings, start: datetime, end: datetime, client=None) -> AssistantNote:
    def collect():
        with state.db.session() as s:
            hours = s.scalars(select(AssistantNote).where(AssistantNote.kind == "digest_hour", AssistantNote.period_start >= start,
                                                          AssistantNote.period_end <= end).order_by(AssistantNote.period_start)).all()
            lessons = s.scalars(select(AssistantNote).where(AssistantNote.kind == "lesson", AssistantNote.status != "rejected")
                                .order_by(AssistantNote.seen.desc()).limit(20)).all()
            facts = gather(s, start, end)
            return ([f"[{h.period_start:%H:%M}] {h.body}" for h in hours if not h.body.startswith("Quiet:")],
                    [f"{n.subject} | {n.body} (seen {n.seen} days, {n.status})" for n in lessons], facts)
    hours, lessons, facts = await asyncio.to_thread(collect)
    red = _redactor(state, settings)
    facts = red.data(facts)
    user = ("Hourly digests (quiet hours left out):\n" + ("\n".join(hours) or "All hours were quiet.") +
            "\n\nThe day's statistics:\n" + json.dumps(facts, default=str, ensure_ascii=False) +
            ("\n\nLessons already known (repeat one, with the same subject, if today's data shows it again):\n" +
             "\n".join(lessons) if lessons else ""))
    text, _, _ = await _complete(settings, DAY_PROMPT, red.text(user), client)
    summary, found = parse_day(red.text(text))

    def save():
        with state.db.session() as s:
            n = AssistantNote(kind="digest_day", status="active", title=f"Daily digest {start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC",
                              body=summary or "Nothing notable.", period_start=start, period_end=end, facts=facts,
                              model=settings.model)
            s.add(n)
            record_lessons(s, found, settings.model)
            s.flush()
            s.expunge(n)
            return n
    return await asyncio.to_thread(save)


def _last_end(s: Session, kind: str) -> datetime | None:
    return s.scalar(select(func.max(AssistantNote.period_end)).where(AssistantNote.kind == kind))


_running = False


async def tick(state) -> str | None:
    """Called by the background loop every 30 seconds: writes a digest when one is due. Returns what it did."""
    global _running
    from .assistant import AssistantError, Settings
    if _running:
        return None
    with state.db.session() as s:
        settings = Settings.load(s, state.vault)
        if not (settings.ready and settings.digests):
            return None
        now = utcnow().replace(second=0, microsecond=0)
        step = timedelta(minutes=max(15, min(1440, settings.digest_minutes)))
        last_hour = _last_end(s, "digest_hour") or (now - step)
        last_day = _last_end(s, "digest_day")
    due_hour = now - last_hour >= step
    day_end = now.replace(minute=0, hour=max(0, min(23, settings.daily_hour)))
    if day_end > now:
        day_end -= timedelta(days=1)
    due_day = last_day is None or last_day < day_end
    if not (due_hour or due_day):
        return None
    why = await asyncio.to_thread(busy, state)
    if why:
        return f"postponed: {why}"
    _running = True
    try:
        if due_hour:
            start = max(last_hour, now - timedelta(hours=6))     # after a long pause, cover at most 6 hours
            await hourly(state, settings, start, now)
            return "hourly digest written"
        await daily(state, settings, day_end - timedelta(days=1), day_end)
        return "daily digest written"
    except AssistantError as exc:
        log.warning("Assistant digest failed: %s", exc)
        return f"failed: {exc}"
    finally:
        _running = False


def prune(s: Session) -> None:
    now = utcnow()
    s.execute(delete(AssistantNote).where(AssistantNote.kind == "digest_hour", AssistantNote.created_at < now - timedelta(days=30)))
    s.execute(delete(AssistantNote).where(AssistantNote.kind == "digest_day", AssistantNote.created_at < now - timedelta(days=400)))
    s.execute(delete(AssistantNote).where(AssistantNote.kind == "lesson", AssistantNote.status == "rejected",
                                          AssistantNote.updated_at < now - timedelta(days=90)))
    # an unconfirmed lesson that hasn't come up again in 60 days was probably a one-off
    s.execute(delete(AssistantNote).where(AssistantNote.kind == "lesson", AssistantNote.status == "proposed",
                                          AssistantNote.updated_at < now - timedelta(days=60)))


__all__ = ["tick", "prune", "prompt_context", "search_notes", "add_note", "record_lessons", "gather", "hourly", "daily",
           "probe_baseline", "device_baseline", "isp_baselines", "or_"]
