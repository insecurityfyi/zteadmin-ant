"""AI assistant: endpoint guard, secret redaction, read-only tools, the tool-calling loop, the pages and the log."""
import base64
import json
import time
from datetime import timedelta

import httpx
import respx
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from linkwatch.server import assistant, assistant_tools
from linkwatch.server.assistant import Redactor, Settings, calls_in, endpoint_problem
from linkwatch.server.models import (Alert, AssistantQuery, Device, Integration, PathProbe, PathResult, Poller, Setting, Site,
                                     SnmpProfile, utcnow)

SECRET = "Sup3rSecretFmcPassw0rd!"
COMMUNITY = "n0c-community-xyz"
ENDPOINT = "https://a1s1.example.net/api"


def test_endpoint_guard_keeps_it_self_hosted():
    assert endpoint_problem("https://a1s1.perrego.net/api") is None
    assert endpoint_problem("http://127.0.0.1:11434/v1") is None
    assert endpoint_problem("http://10.20.0.5:11434/v1") is None
    assert endpoint_problem("http://ollama.lan:11434/v1") is None
    for cloud in ("https://api.openai.com/v1", "https://api.anthropic.com/v1", "https://openrouter.ai/api/v1",
                  "https://myco.openai.azure.com/openai", "https://generativelanguage.googleapis.com/v1beta/openai",
                  "https://bedrock-runtime.us-east-1.amazonaws.com"):
        assert "public AI service" in endpoint_problem(cloud), cloud
    assert "https" in endpoint_problem("http://llm.example.com/v1")      # plain HTTP over the internet
    assert "login" in endpoint_problem("https://user:pw@a1s1.perrego.net/api")
    assert endpoint_problem("ftp://x") and endpoint_problem("")


def test_redactor_removes_secrets_and_keeps_network_data():
    red = Redactor({SECRET, COMMUNITY})
    data = {"name": "FTD Atlanta", "ip": "10.1.2.3", "note": f"login failed with {SECRET}",
            "password": "hunter2", "api_key": "abc", "tokens": [{"id": 1}], "status": "up", "loss_pct": 2.5,
            "desc": f"community {COMMUNITY} on vlan 20", "hdr": "Authorization: Bearer abcdefghijklmnop1234",
            "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
            "blob": "x" * 5 + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1", "mac": "00:11:22:33:44:55"}
    out = json.dumps(red.data(data))
    for leaked in (SECRET, COMMUNITY, "hunter2", "abcdefghijklmnop1234", "MIIEow", "eyJhbGci", "A1b2C3d4E5f6G7h8"):
        assert leaked not in out, leaked
    for kept in ("FTD Atlanta", "10.1.2.3", "vlan 20", "00:11:22:33:44:55", "2.5"):
        assert kept in out, kept
    assert red.count >= 8
    assert red.text("my password: hunter2 please") == "my [redacted] please"


def test_text_tool_calls_from_small_models():
    names = {"list_alerts", "device_detail"}
    native = {"content": "", "tool_calls": [{"id": "c1", "function": {"name": "list_alerts", "arguments": '{"state":"open"}'}}]}
    assert calls_in(native, names) == [{"id": "c1", "name": "list_alerts", "args": {"state": "open"}}]
    text = {"content": '```json\n{"name": "device_detail", "arguments": {"device": "core-sw1"}}\n```', "tool_calls": []}
    got = calls_in(text, names)
    assert got[0]["name"] == "device_detail" and got[0]["args"] == {"device": "core-sw1"} and got[0]["text"]
    assert calls_in({"content": '{"name": "drop_tables"}', "tool_calls": []}, names) == []
    assert calls_in({"content": "The network looks fine.", "tool_calls": []}, names) == []


def seed(app):
    st = app.state.lw
    with st.db.session() as s:
        site = Site(name="Atlanta")
        s.add(site)
        s.add(Poller(id=1, name="poller-atl", key_hash="k1"))
        s.add(SnmpProfile(name="v2", version="2c", config_enc=st.vault.seal({"community": COMMUNITY})))
        s.flush()
        d = Device(hostname="atl-fw1", ip="10.30.0.1", type="Firewall", status="down", status_reason="No ping", site_id=site.id)
        s.add(d)
        s.add(Device(hostname="atl-sw1", ip="10.30.0.2", type="Switch", status="up", site_id=site.id))
        s.flush()
        s.add(Alert(rule_key="device_down", ref=f"device:{d.id}", device_id=d.id, severity="crit", title="atl-fw1 is down"))
        s.add(Integration(kind="ftd", name="FMC", status="ok", config_enc=st.vault.seal({"host": "fmc.local", "password": SECRET}),
                          data={"type": "ftd", "tunnels": [{"name": "ATL-HQ", "status": "down", "peer": "203.0.113.9",
                                                            "note": f"psk mismatch {SECRET}"},
                                                           {"name": "CLT-HQ", "status": "up"}]}))
        s.add(PathProbe(id=7, name="Atlanta office", target="203.0.113.50", poller_ids=[1], latency_ms=100))
        now = utcnow()
        for i in range(6):
            slow = i == 5
            s.add(PathResult(probe_id=7, poller_id=1, ts=now - timedelta(minutes=5 * (5 - i)), ok=True, reached=True,
                             hop_count=3, loss_pct=0.0, avg_ms=180.0 if slow else 30.0, worst_ms=220.0 if slow else 40.0,
                             jitter_ms=4.0, hops=[{"n": 1, "ip": "10.30.0.1", "loss": 0, "avg": 1.0, "worst": 2.0, "jitter": 0.1},
                                                  {"n": 2, "ip": "198.51.100.1", "loss": 0, "avg": 170.0 if slow else 20.0,
                                                   "worst": 200.0, "jitter": 3.0},
                                                  {"n": 3, "ip": "203.0.113.50", "loss": 0, "avg": 180.0 if slow else 30.0,
                                                   "worst": 220.0, "jitter": 4.0}]))


def test_tools_read_only_and_never_return_credentials(app):
    seed(app)
    st = app.state.lw
    out = assistant_tools.run(st, "search_devices", {"query": "atlanta"})
    assert out["total"] == 2 and out["devices"][0]["name"] == "atl-fw1"          # down first
    detail = assistant_tools.run(st, "device_detail", {"device": "atl-fw1"})
    assert detail["open_alerts"][0]["title"] == "atl-fw1 is down" and detail["url"].startswith("/devices/")
    assert "candidates" in assistant_tools.run(st, "device_detail", {"device": "atl"})
    probes = assistant_tools.run(st, "list_path_probes", {"search": "atlanta"})
    assert probes["probes"][0]["from_pollers"][0]["status"] == "degraded"
    pd = assistant_tools.run(st, "path_probe_detail", {"probe": "Atlanta"})
    row = pd["from_pollers"][0]
    assert row["avg_ms"] == 180 and row["last_7d"]["median_ms"] == 30 and row["hops"][1]["adds_ms"] == 169
    assert assistant_tools.run(st, "nope", {})["error"].startswith("There is no tool")
    assert "error" in assistant_tools.run(st, "device_history", {"device": "missing-box"})
    # integration data holds a copy of the password under an innocent key; with redaction it never gets out
    with st.db.session() as s:
        red = Redactor(assistant.known_secrets(s, st.vault))
    tunnels = assistant_tools.run(st, "integration_data", {"integration": "ftd", "section": "tunnels", "match": "ATL"})
    assert [t["name"] for t in tunnels["data"]] == ["ATL-HQ"]
    every = json.dumps(red.data({n: assistant_tools.run(st, n, {}) for n in assistant_tools.TOOLS}))
    every += json.dumps(red.data(tunnels))
    assert SECRET not in every and COMMUNITY not in every
    with st.db.session() as s:          # nothing was written
        assert s.scalar(select(func.count(AssistantQuery.id))) == 0
        assert s.scalar(select(func.count(Device.id))) == 2


def model_server(seen: list):
    """A fake OpenAI-compatible server: asks for the path probe list, then answers."""
    def chat(request: httpx.Request):
        body = json.loads(request.content)
        seen.append(body)
        if request.headers.get("authorization") != "Bearer sk-local-test-key-123456":
            return httpx.Response(401, json={"detail": "bad key"})
        if not any(m["role"] == "tool" for m in body["messages"]):
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "path_probe_detail", "arguments": '{"probe": "Atlanta"}'}},
                {"id": "c2", "type": "function", "function": {"name": "integration_data",
                                                              "arguments": '{"integration": "ftd", "section": "tunnels"}'}}]}}],
                "usage": {"prompt_tokens": 900, "completion_tokens": 20}})
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content":
            "The [Atlanta office](/probes/7?poller=1) path jumped from **30 ms to 180 ms** at hop 2 (198.51.100.1), "
            "and the ATL-HQ tunnel is down."}}], "usage": {"prompt_tokens": 1500, "completion_tokens": 40}})
    router = respx.mock(assert_all_called=False)
    router.post(f"{ENDPOINT}/chat/completions").mock(side_effect=chat)
    router.get(f"{ENDPOINT}/models").mock(return_value=httpx.Response(200, json={"data": [
        {"id": "qwen2.5:7b", "owned_by": "ollama"}, {"id": "llama3.1:8b", "owned_by": "ollama"}]}))
    return router


def wait(client, qid):
    for _ in range(100):
        q = client.get(f"/assistant/q/{qid}").json()
        if q["state"] != "running":
            return q
        time.sleep(0.05)
    raise AssertionError("never finished")


def test_settings_ask_and_log(logged_in, app):
    seed(app)
    seen: list = []
    with model_server(seen):
        assert "Not set up yet" in logged_in.get("/assistant").text
        r = logged_in.post("/settings/assistant", data={"base_url": "https://api.openai.com/v1", "enabled": "on", "model": "gpt-4o"})
        assert "public AI service" in r.text
        r = logged_in.post("/settings/assistant/test", data={"base_url": ENDPOINT, "api_key": "sk-local-test-key-123456"})
        page = r.text
        assert "2 models offered" in page and 'option value="qwen2.5:7b"' in page
        # the model list lives in the database, not the sign-in cookie (which nginx caps at 8 KB per header)
        assert "qwen2.5" not in base64.b64decode(logged_in.cookies["lw_session"].split(".")[0] + "==").decode()
        assert 'option value="llama3.1:8b"' in logged_in.get("/settings").text
        logged_in.post("/settings/assistant", data={"base_url": ENDPOINT, "api_key": "sk-local-test-key-123456", "model": "qwen2.5:7b",
                                                     "enabled": "on", "verify_tls": "on", "native_tools": "on", "access": "everyone",
                                                     "timeout_s": "60", "max_steps": "4", "log_days": "90"})
        with app.state.lw.db.session() as s:
            cfg = Settings.load(s, app.state.lw.vault)
            raw = s.get(Setting, assistant.SETTING).value
        assert cfg.ready and cfg.api_key == "sk-local-test-key-123456" and "sk-local" not in raw     # stored encrypted
        settings_page = logged_in.get("/settings").text
        assert "sk-local-test-key-123456" not in settings_page and "3456" in settings_page          # only masked
        assert 'href="/assistant"' in logged_in.get("/").text

        r = logged_in.post("/assistant/ask", json={"question": f"Why is the Atlanta path slow? fyi the password is {SECRET}"})
        assert r.status_code == 200
        q = wait(logged_in, r.json()["id"])
        assert q["state"] == "ok", q
        assert "30 ms to 180 ms" in q["answer"] and [t["name"] for t in q["tools"]] == ["path_probe_detail", "integration_data"]
        assert q["redactions"] >= 2
        sent = json.dumps(seen)
        assert SECRET not in sent and "sk-local-test-key" not in sent
        assert seen[0]["model"] == "qwen2.5:7b" and seen[0]["tools"] and "atl-fw1" in seen[0]["messages"][0]["content"]
        assert "ATL-HQ" in sent and "198.51.100.1" in sent

        # follow-up in the same conversation carries the history
        r2 = logged_in.post("/assistant/ask", json={"question": "And CLT?", "conversation": r.json()["conversation"]})
        wait(logged_in, r2.json()["id"])
        assert "30 ms to 180 ms" in json.dumps(seen[-1]["messages"])

        with app.state.lw.db.session() as s:
            row = s.scalars(select(AssistantQuery).order_by(AssistantQuery.id)).first()
            assert row.username == "admin" and SECRET not in row.question and row.endpoint == "a1s1.example.net"
            assert row.prompt_tokens == 2400 and row.tools[0]["args"] == {"probe": "Atlanta"}
        log = logged_in.get("/admin/assistant").text
        assert "Why is the Atlanta path slow?" in log and "path_probe_detail" in log and SECRET not in log
        conv = logged_in.get(f"/assistant/conversation/{r.json()['conversation']}").json()
        assert len(conv["items"]) == 2

        # a read-only user can ask, but not change the settings or read the log or others' answers
        logged_in.post("/admin/users", data={"username": "noc", "password": "noc-password-123", "role": "viewer"})
        with TestClient(app) as viewer:   # kept open: answers run on the client's event loop
            viewer.post("/login", data={"username": "noc", "password": "noc-password-123"})
            assert "Ask" in viewer.get("/assistant").text
            rv = viewer.post("/assistant/ask", json={"question": "Anything down?"})
            assert rv.status_code == 200 and wait(viewer, rv.json()["id"])["state"] == "ok"
            assert viewer.get(f"/assistant/q/{r.json()['id']}").status_code == 404
            viewer.post("/settings/assistant", data={"base_url": ENDPOINT, "model": "x"})
            with app.state.lw.db.session() as s:
                assert Settings.load(s, app.state.lw.vault).model == "qwen2.5:7b"
            assert "Only admins" in viewer.get("/admin/assistant", follow_redirects=True).text
            logged_in.post("/settings/assistant", data={"base_url": ENDPOINT, "model": "qwen2.5:7b", "enabled": "on", "access": "admins"})
            assert viewer.post("/assistant/ask", json={"question": "hi"}).status_code == 403


def test_bad_key_and_unreachable_are_logged_as_errors(logged_in, app):
    seen: list = []
    with model_server(seen):
        logged_in.post("/settings/assistant", data={"base_url": ENDPOINT, "api_key": "wrong-key-000000", "model": "qwen2.5:7b",
                                                     "enabled": "on", "native_tools": "on"})
        q = wait(logged_in, logged_in.post("/assistant/ask", json={"question": "hello"}).json()["id"])
        assert q["state"] == "error" and "refused the API key" in q["error"]
    with respx.mock() as router:
        router.post(f"{ENDPOINT}/chat/completions").mock(side_effect=httpx.ConnectError("no route"))
        q = wait(logged_in, logged_in.post("/assistant/ask", json={"question": "hello"}).json()["id"])
        assert q["state"] == "error" and "Couldn't reach a1s1.example.net" in q["error"]


def test_prompted_tools_for_models_without_tool_calling(logged_in, app):
    seed(app)
    seen = []

    def chat(request):
        body = json.loads(request.content)
        seen.append(body)
        assert "tools" not in body
        if len(seen) == 1:
            return httpx.Response(200, json={"choices": [{"message": {"content": '{"name": "list_alerts", "arguments": {}}'}}]})
        assert "atl-fw1 is down" in body["messages"][-1]["content"]
        return httpx.Response(200, json={"choices": [{"message": {"content": "One critical alert: atl-fw1 is down."}}]})
    with respx.mock() as router:
        router.post(f"{ENDPOINT}/chat/completions").mock(side_effect=chat)
        logged_in.post("/settings/assistant", data={"base_url": ENDPOINT, "model": "phi3", "enabled": "on"})   # native tools off
        q = wait(logged_in, logged_in.post("/assistant/ask", json={"question": "Any alerts?"}).json()["id"])
    assert q["state"] == "ok" and q["answer"].startswith("One critical alert") and q["tools"][0]["name"] == "list_alerts"
    assert "reply with only this JSON" in seen[0]["messages"][0]["content"]


def test_prune_and_interrupted(app):
    st = app.state.lw
    with st.db.session() as s:
        s.add(AssistantQuery(conversation="c", question="old", state="ok", at=utcnow() - timedelta(days=100)))
        s.add(AssistantQuery(conversation="c", question="stuck", state="running", at=utcnow() - timedelta(hours=2)))
        s.add(AssistantQuery(conversation="c", question="new", state="ok"))
    with st.db.session() as s:
        assistant.prune(s, 30)
    with st.db.session() as s:
        rows = {q.question: q for q in s.scalars(select(AssistantQuery))}
    assert set(rows) == {"stuck", "new"} and rows["stuck"].state == "error"
