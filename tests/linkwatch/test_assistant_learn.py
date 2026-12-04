"""The assistant learning from telemetry: baselines, digests, lessons, memory, feedback and the Insights page."""
import asyncio
import json
from datetime import timedelta

import httpx
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from linkwatch.server import assistant, assistant_learn as learn, assistant_tools
from linkwatch.server.assistant import Settings, endpoint_problem, model_problem
from linkwatch.server.models import AssistantNote, AssistantQuery, Event, utcnow

from .test_assistant import ENDPOINT, SECRET, model_server, seed, wait

CFG = Settings(enabled=True, base_url=ENDPOINT, model="qwen3.5:4b", api_key="sk-local-test-key-123456")


def test_local_model_endpoint_and_cloud_models():
    assert endpoint_problem("http://linkwatch-ollama:11434/v1") is None          # the container on vc1
    assert "https" in endpoint_problem("http://llm.example.com/v1")
    assert model_problem("qwen3.5:4b") is None and model_problem("qwen3.5:9b") is None
    assert "ollama.com" in model_problem("gpt-oss:120b-cloud") and model_problem("qwen3-coder:480b-cloud")


def test_baselines(app):
    seed(app)
    st = app.state.lw
    with st.db.session() as s:
        b = learn.probe_baseline(s, 7, 1)
        assert b["runs"] == 6 and b["median_ms"] == 30 and b["p90_ms"] > 30
        assert learn.probe_baseline(s, 7, 2) is None                     # no history from that poller
    out = assistant_tools.run(st, "learned_baselines", {"probe": "Atlanta"})
    assert out["from_pollers"][0]["baseline"]["median_ms"] == 30
    assert "isps" in assistant_tools.run(st, "learned_baselines", {})


def digest_server(seen: list, day_reply: str = ""):
    def chat(request):
        body = json.loads(request.content)
        seen.append(body)
        if "daily digest" in body["messages"][0]["content"]:
            return httpx.Response(200, json={"choices": [{"message": {"content": day_reply}}]})
        return httpx.Response(200, json={"choices": [{"message": {"content":
            "<think>let me see</think>- Atlanta office from poller-atl rose to 180 ms (normal 30 ms) at hop 2.\n- atl-fw1 went down."}}]})
    router = respx.mock(assert_all_called=False)
    router.post(f"{ENDPOINT}/chat/completions").mock(side_effect=chat)
    return router


def test_hourly_digest_quiet_and_notable(app):
    st = app.state.lw
    now = utcnow()
    seen: list = []
    with digest_server(seen):
        quiet = asyncio.run(learn.hourly(st, CFG, now - timedelta(hours=2), now - timedelta(hours=1)))
        assert quiet.body.startswith("Quiet") and quiet.model is None and not seen       # no model call for a quiet hour
        seed(app)
        with st.db.session() as s:
            s.add(Event(kind="integration", severity="warn", message=f"FMC login failed: {SECRET}"))
        n = asyncio.run(learn.hourly(st, CFG, now - timedelta(hours=1), utcnow() + timedelta(minutes=1)))
    assert n.model == "qwen3.5:4b" and "180 ms" in n.body and "<think>" not in n.body
    sent = json.dumps(seen)
    assert SECRET not in sent and "path_deviations" in sent and "atl-fw1 is down" in sent
    assert seen[0]["reasoning_effort"] == "none"                     # no slow "thinking" on a CPU unless asked
    assert SECRET not in json.dumps(n.facts)
    assert any(d["probe"].startswith("Atlanta office") for d in n.facts["path_deviations"])


DAY = """SUMMARY:
- Atlanta office latency rose to 180 ms around 22:00 (normal 30 ms).
LESSONS:
- probe:Atlanta office | Atlanta office latency rises sharply in the evening while atl-fw1 is down
- none | none"""


def test_daily_digest_lessons_dedupe_and_review(logged_in, app):
    seed(app)
    st = app.state.lw
    now = utcnow()
    seen: list = []
    with digest_server(seen, DAY):
        d1 = asyncio.run(learn.daily(st, CFG, now - timedelta(days=1), now))
        asyncio.run(learn.daily(st, CFG, now - timedelta(days=1), now))
    assert d1.body.startswith("- Atlanta office latency") and "LESSONS" not in d1.body
    with st.db.session() as s:
        lessons = s.scalars(select(AssistantNote).where(AssistantNote.kind == "lesson")).all()
        assert len(lessons) == 1 and lessons[0].seen == 2 and lessons[0].status == "proposed"
        assert lessons[0].subject == "probe:Atlanta office"
        lid = lessons[0].id
        assert "Confirmed lessons" not in learn.prompt_context(s)          # proposed ones aren't trusted yet
    page = logged_in.get("/assistant/insights").text
    assert "rises sharply in the evening" in page and "proposed" in page and "Daily digests" in page
    logged_in.post(f"/assistant/insights/{lid}/confirm")
    logged_in.post("/assistant/insights/notes", data={"title": "Atlanta primary ISP is Brightspeed", "subject": "site:Atlanta"})
    with st.db.session() as s:
        ctx = learn.prompt_context(s)
    assert "Confirmed lessons" in ctx and "rises sharply" in ctx and "Brightspeed" in ctx and "Latest daily digest" in ctx
    found = assistant_tools.run(st, "search_memory", {"query": "Atlanta latency"})
    assert found["results"] and found["results"][0]["kind"] in ("lesson", "digest_day")
    assert assistant_tools.run(st, "search_memory", {"query": "brightspeed", "kind": "note"})["results"][0]["title"].startswith("Atlanta")
    # a read-only user can read Insights but not confirm, reject or add
    logged_in.post("/admin/users", data={"username": "noc", "password": "noc-password-123", "role": "viewer"})
    with TestClient(app) as viewer:
        viewer.post("/login", data={"username": "noc", "password": "noc-password-123"})
        assert "Lessons" in viewer.get("/assistant/insights").text
        viewer.post(f"/assistant/insights/{lid}/reject")
        viewer.post("/assistant/insights/notes", data={"title": "viewer note"})
    with st.db.session() as s:
        assert s.get(AssistantNote, lid).status == "confirmed"
        assert not s.scalars(select(AssistantNote).where(AssistantNote.title == "viewer note")).all()
    logged_in.post(f"/assistant/insights/{lid}/reject")
    with st.db.session() as s:
        assert s.get(AssistantNote, lid).status == "rejected"
        learn.record_lessons(s, [("probe:Atlanta office", "Atlanta office latency rises sharply in the evening while atl-fw1 is down")], "m")
    with st.db.session() as s:
        assert s.get(AssistantNote, lid).status == "rejected"          # a rejected lesson isn't proposed again


def test_learned_context_reaches_the_model_and_feedback(logged_in, app):
    seed(app)
    st = app.state.lw
    with st.db.session() as s:
        learn.add_note(s, "Atlanta primary ISP is Brightspeed", "", "admin")
    seen: list = []
    with model_server(seen):
        logged_in.post("/settings/assistant", data={"base_url": ENDPOINT, "api_key": "sk-local-test-key-123456",
                                                     "model": "qwen3.5:4b", "enabled": "on", "native_tools": "on"})
        r = logged_in.post("/assistant/ask", json={"question": "Why is the Atlanta path slow?"}).json()
        q = wait(logged_in, r["id"])
        assert "Brightspeed" in seen[0]["messages"][0]["content"]
        assert {t["function"]["name"] for t in seen[0]["tools"]} >= {"search_memory", "learned_baselines"}
        assert logged_in.post(f"/assistant/rate/{q['id']}", json={"rating": 1}).json()["rating"] == 1
        with st.db.session() as s:
            f = s.scalars(select(AssistantNote).where(AssistantNote.kind == "finding")).one()
            assert "30 ms to 180 ms" in f.body and f.author == "admin"
        logged_in.post(f"/assistant/rate/{q['id']}", json={"rating": -1})
        with st.db.session() as s:
            assert not s.scalars(select(AssistantNote).where(AssistantNote.kind == "finding")).all()
            assert s.get(AssistantQuery, q["id"]).rating == -1
        # a thumbs-down answer is left out of the conversation history
        r2 = logged_in.post("/assistant/ask", json={"question": "And now?", "conversation": r["conversation"]}).json()
        wait(logged_in, r2["id"])
        assert "30 ms to 180 ms" not in json.dumps(seen[-1]["messages"])
        assert logged_in.post("/assistant/rate/999", json={"rating": 1}).status_code == 404


def test_tick_schedules_and_backs_off(app, monkeypatch):
    st = app.state.lw
    with st.db.session() as s:
        Settings(enabled=True, base_url=ENDPOINT, model="qwen3.5:4b", digests=True, daily_hour=0).save(s, st.vault)
    monkeypatch.setattr(learn, "busy", lambda state: "server busy (load 9.0)")
    assert asyncio.run(learn.tick(st)) == "postponed: server busy (load 9.0)"
    monkeypatch.setattr(learn, "busy", lambda state: None)
    seen: list = []
    with digest_server(seen, DAY):
        assert asyncio.run(learn.tick(st)) == "hourly digest written"
        assert asyncio.run(learn.tick(st)) == "daily digest written"
        assert asyncio.run(learn.tick(st)) is None                       # nothing due
    with st.db.session() as s:
        Settings(enabled=True, base_url=ENDPOINT, model="m", digests=False).save(s, st.vault)
    assert asyncio.run(learn.tick(st)) is None
    with st.db.session() as s:
        s.add(AssistantNote(kind="digest_hour", title="old", body="x", created_at=utcnow() - timedelta(days=40)))
        learn.prune(s)
    with st.db.session() as s:
        assert not s.scalars(select(AssistantNote).where(AssistantNote.title == "old")).all()


def test_settings_save_learning_options(logged_in, app):
    r = logged_in.post("/settings/assistant", data={"base_url": "http://linkwatch-ollama:11434/v1", "model": "qwen3.5:4b",
                                                     "enabled": "on", "digests": "on", "digest_minutes": "30", "daily_hour": "7"})
    assert r.status_code == 200
    with app.state.lw.db.session() as s:
        cfg = Settings.load(s, app.state.lw.vault)
    assert cfg.ready and cfg.digests and cfg.digest_minutes == 30 and cfg.daily_hour == 7 and not cfg.think
    r = logged_in.post("/settings/assistant", data={"base_url": "http://linkwatch-ollama:11434/v1", "model": "gpt-oss:120b-cloud", "enabled": "on"})
    assert "ollama.com" in r.text
    page = logged_in.get("/settings").text
    assert "Learning from telemetry" in page and "linkwatch-ollama" in page
    assert 'href="/assistant"' in logged_in.get("/").text.split("Overview")[0]    # Assistant comes first in the menu
