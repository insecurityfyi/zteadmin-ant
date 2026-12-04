"""The AI assistant: ask questions about the network in plain English, answered by your own self-hosted model.

VisCon1 talks to any OpenAI-compatible chat endpoint (Open WebUI's ``/api``, Ollama's ``/v1``, vLLM, LM Studio...).
The model can only *read*: it is given a fixed set of lookup tools (assistant_tools.py) that query VisCon1's own
database, and none of them can change anything, reach a device, or see a credential.

Guardrails, in the order a question meets them:

* **Self-hosted only.** The endpoint must not be a public AI cloud (see ``CLOUD_HOSTS``), plain HTTP is accepted only
  for loopback and private addresses, and credentials in the URL are refused. Settings are admin-only.
* **No secrets out.** Every tool reads from an allow-list of fields and never touches the encrypted columns
  (integration logins, SNMP communities, saved SSH logins, API keys). On top of that, everything that leaves for the
  model (the question, the history, each tool result) goes through ``Redactor``: keys that name a secret are
  blanked, token-shaped strings (PEM blocks, bearer tokens, JWTs, long random strings) are removed, and every secret
  VisCon1 itself holds is matched literally and replaced.
* **Logged.** Every question is stored in ``AssistantQuery`` with the user, address, the tools the model called and
  their arguments, the answer, the model and timing, and listed under Administration > Assistant log.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from .db import get_setting, set_setting
from .models import AssistantQuery, Integration, SnmpProfile, SshTarget, Transport, utcnow

log = logging.getLogger("linkwatch.assistant")
SETTING = "assistant"

# Public AI services: the assistant must use your own model, so these are refused outright.
CLOUD_HOSTS = (
    "openai.com", "anthropic.com", "claude.ai", "googleapis.com", "openai.azure.com", "cognitiveservices.azure.com",
    "mistral.ai", "groq.com", "together.xyz", "together.ai", "openrouter.ai", "deepseek.com", "cohere.ai", "cohere.com",
    "x.ai", "perplexity.ai", "fireworks.ai", "amazonaws.com", "huggingface.co", "replicate.com", "deepinfra.com",
    "anyscale.com", "cerebras.ai", "sambanova.ai", "novita.ai", "ollama.com", "githubcopilot.com",
)


@dataclass
class Settings:
    enabled: bool = False
    base_url: str = ""          # e.g. https://a1s1.perrego.net/api (Open WebUI) or http://10.0.0.5:11434/v1 (Ollama)
    api_key: str = ""
    model: str = ""
    verify_tls: bool = True
    timeout_s: int = 180
    max_steps: int = 6          # tool-calling rounds per question
    access: str = "everyone"    # everyone | admins
    log_days: int = 365
    native_tools: bool = True   # send OpenAI "tools"; off = describe them in the prompt (for models without tool calling)
    digests: bool = True        # write hourly and daily telemetry digests and propose lessons (assistant_learn.py)
    digest_minutes: int = 60
    think: bool = False         # let reasoning models think before answering (better, much slower on a CPU)
    daily_hour: int = 6         # UTC hour the daily digest covering the previous 24 hours is written

    @classmethod
    def load(cls, s: Session, vault) -> "Settings":
        raw = vault.open(get_setting(s, SETTING))
        known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def save(self, s: Session, vault) -> None:
        set_setting(s, SETTING, vault.seal(asdict(self)))

    @property
    def ready(self) -> bool:
        return bool(self.enabled and self.base_url and self.model)

    @property
    def host(self) -> str:
        return urlsplit(self.base_url).netloc

    def allowed(self, user) -> bool:
        return user is not None and (self.access == "everyone" or user.role == "admin")


def endpoint_problem(url: str) -> str | None:
    """Why this endpoint can't be used, or None. Keeps the assistant on a model you host yourself."""
    url = (url or "").strip()
    if not url:
        return "Enter the endpoint URL."
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "The endpoint must be an http:// or https:// URL."
    if parts.username or parts.password:
        return "Don't put a login in the URL; use the API key field."
    if parts.query or parts.fragment:
        return "The endpoint URL can't have a query string."
    host = parts.hostname.lower().rstrip(".")
    if any(host == h or host.endswith("." + h) for h in CLOUD_HOSTS):
        return f"{host} is a public AI service. The assistant only talks to a model you host yourself."
    if parts.scheme == "http" and not _local(host) and "." in host:
        return "Use https:// for anything that isn't on this server or a private network, so questions and data are encrypted."
    return None


CLOUD_MODEL = re.compile(r"(^|[-:])cloud($|[-:])", re.I)


def model_problem(model: str) -> str | None:
    """Ollama's cloud models (e.g. gpt-oss:120b-cloud) are run on ollama.com, so they're refused like a cloud API."""
    if model and CLOUD_MODEL.search(model):
        return f"{model} is an Ollama cloud model: it runs on ollama.com, not on your server. Pick a local model."
    return None


def _local(host: str) -> bool:
    if host in ("localhost",) or host.endswith((".local", ".lan", ".internal", ".home.arpa")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


# ------------------------------------------------------------------ redaction
SECRET_KEY = re.compile(
    r"pass(word|wd|phrase)?$|^pass|secret|token|api[_-]?key|apikey|private[_-]?key|priv[_-]?key|auth[_-]?key|community|"
    r"cookie|credential|psk|pre[_-]?shared|bearer|session[_-]?id|signature|cred_enc|config_enc|key_hash|password_hash", re.I)
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),                     # JWT
    re.compile(r"\b(password|passwd|pwd|secret|token|api[_-]?key|community)\s*[:=]\s*\S+", re.I),
    re.compile(r"\b(sk|pk|rk|ghp|gho|ghs|xox[abprs]|AKIA|lwk|lwp|nss)[-_][A-Za-z0-9_-]{12,}"),           # vendor key prefixes
    re.compile(r"(?<![A-Za-z0-9/+_-])(?=[A-Za-z0-9/+_-]*\d)(?=[A-Za-z0-9/+_-]*[A-Za-z])[A-Za-z0-9/+_-]{40,}={0,2}"),  # long random
]
MASK = "[redacted]"


class Redactor:
    """Removes secrets from anything bound for the model and counts how many it removed."""

    def __init__(self, known: set[str] | None = None):
        # longest first, so a secret that contains another is replaced whole
        self.known = sorted({k for k in (known or set()) if len(k) >= 6}, key=len, reverse=True)
        self.count = 0

    def text(self, value: str) -> str:
        if not value:
            return value
        for k in self.known:
            if k in value:
                self.count += value.count(k)
                value = value.replace(k, MASK)
        for pat in SECRET_PATTERNS:
            value, n = pat.subn(MASK, value)
            self.count += n
        return value

    def data(self, value: Any, depth: int = 0) -> Any:
        if depth > 12:
            return "…"
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                if isinstance(k, str) and SECRET_KEY.search(k) and v not in (None, "", [], {}) and not isinstance(v, (bool, int, float)):
                    self.count += 1
                    out[k] = MASK
                else:
                    out[k] = self.data(v, depth + 1)
            return out
        if isinstance(value, (list, tuple)):
            return [self.data(v, depth + 1) for v in value]
        if isinstance(value, str):
            return self.text(value)
        return value


def known_secrets(s: Session, vault, settings: Settings | None = None) -> set[str]:
    """Every secret VisCon1 holds (integration logins, SNMP credentials, alert targets, saved SSH logins, the model's
    own API key), so any copy that turns up in a tool result is caught even if it hides under an innocent key."""
    out: set[str] = set()

    def walk(v: Any, secret: bool = False) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                walk(x, secret or bool(SECRET_KEY.search(str(k))))
        elif isinstance(v, list):
            for x in v:
                walk(x, secret)
        elif isinstance(v, str) and secret and len(v) >= 6:
            out.add(v)

    for blob in s.scalars(select(Integration.config_enc)):
        walk(vault.open(blob))
    for blob in s.scalars(select(SnmpProfile.config_enc)):
        walk(vault.open(blob))
    for blob in s.scalars(select(Transport.config_enc)):
        walk(vault.open(blob))
    for blob in s.scalars(select(SshTarget.cred_enc).where(SshTarget.cred_enc.is_not(None))):
        walk(vault.open(blob), True)
    if settings and settings.api_key:
        out.add(settings.api_key)
    return out


# ------------------------------------------------------------------ the model
class AssistantError(Exception):
    pass


def _url(settings: Settings, path: str) -> str:
    return settings.base_url.rstrip("/") + path


def _headers(settings: Settings) -> dict[str, str]:
    h = {"Content-Type": "application/json", "User-Agent": "VisCon1-assistant"}
    if settings.api_key:
        h["Authorization"] = f"Bearer {settings.api_key}"
    return h


def _explain(exc: Exception, settings: Settings) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        body = exc.response.text[:200].replace("\n", " ")
        if code in (401, 403):
            return f"The model server refused the API key ({code}). Check the key under Settings > AI assistant. {body}"
        if code == 404:
            return f"Nothing answers at {exc.request.url} (404). Open WebUI's endpoint ends in /api, Ollama's in /v1."
        return f"The model server answered {code}: {body}"
    if isinstance(exc, httpx.TimeoutException):
        return f"The model didn't answer within {settings.timeout_s} seconds. A smaller model, or a longer timeout, helps."
    if isinstance(exc, httpx.HTTPError):
        return f"Couldn't reach {settings.host}: {exc}"
    return str(exc)


async def list_models(settings: Settings, client: httpx.AsyncClient | None = None) -> list[dict[str, Any]]:
    """The models the endpoint offers: [{id, owned_by}]. Used by Test connection and the model picker."""
    own = client is None
    client = client or httpx.AsyncClient(timeout=20, verify=settings.verify_tls)
    try:
        r = await client.get(_url(settings, "/models"), headers=_headers(settings))
        r.raise_for_status()
        body = r.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise AssistantError(_explain(exc, settings)) from exc
    finally:
        if own:
            await client.aclose()
    rows = body.get("data") if isinstance(body, dict) else body
    out = []
    for m in rows or []:
        if isinstance(m, dict) and m.get("id"):
            out.append({"id": str(m["id"]), "owned_by": str(m.get("owned_by") or "")})
    return sorted(out, key=lambda m: m["id"])


async def chat(settings: Settings, messages: list[dict], tools: list[dict] | None,
               client: httpx.AsyncClient) -> dict[str, Any]:
    body: dict[str, Any] = {"model": settings.model, "messages": messages, "stream": False, "temperature": 0.2}
    if tools:
        body["tools"] = tools
    if not settings.think:
        # Qwen3/3.5 and other reasoning models "think" before answering by default, which is slow on a CPU.
        # Ollama and vLLM read this; a server that rejects it is retried without.
        body["reasoning_effort"] = "none"
    try:
        r = await client.post(_url(settings, "/chat/completions"), headers=_headers(settings), json=body)
        if r.status_code == 400 and "reasoning_effort" in body and "reason" in r.text.lower():
            body.pop("reasoning_effort")
            r = await client.post(_url(settings, "/chat/completions"), headers=_headers(settings), json=body)
        r.raise_for_status()
        data = r.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise AssistantError(_explain(exc, settings)) from exc
    choices = data.get("choices") if isinstance(data, dict) else None
    if not choices:
        raise AssistantError("The model server's answer had no choices: " + json.dumps(data)[:200])
    msg = choices[0].get("message") or {}
    usage = data.get("usage") or {}
    content = THINK.sub("", msg.get("content") or "").strip()
    return {"content": content, "tool_calls": msg.get("tool_calls") or [],
            "prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage.get("completion_tokens")}


THINK = re.compile(r"<think>.*?(</think>|$)", re.S)
TEXT_CALL = re.compile(r"^\s*(```(?:json)?\s*)?(\{.*\})\s*(```)?\s*$", re.S)


def calls_in(reply: dict[str, Any], names: set[str]) -> list[dict[str, Any]]:
    """Tool calls from a reply: native ones, or one written as JSON in the text (smaller models often do that)."""
    out = []
    for i, c in enumerate(reply["tool_calls"]):
        fn = c.get("function") or {}
        args = fn.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args or "{}")
            except ValueError:
                args = {}
        out.append({"id": c.get("id") or f"call_{i}", "name": fn.get("name") or "", "args": args if isinstance(args, dict) else {}})
    if out:
        return out
    m = TEXT_CALL.match(reply["content"] or "")
    if m:
        try:
            obj = json.loads(m.group(2))
        except ValueError:
            return []
        name = obj.get("name") or obj.get("tool") or (obj.get("function") or {}).get("name") if isinstance(obj, dict) else None
        if name in names:
            args = obj.get("arguments") or obj.get("parameters") or obj.get("args") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {}
            return [{"id": "call_text", "name": name, "args": args if isinstance(args, dict) else {}, "text": True}]
    return []


SYSTEM = """You are the {app} assistant, built into {app}, a network monitoring system. You answer questions from \
network engineers about their own network: devices, ports, alerts, the event log, path probes (hop-by-hop traces from \
pollers), speed tests, pollers and integrations such as Zscaler and Cisco FTD.

Rules:
- Use the tools to look things up. Never invent devices, numbers or causes. If the data doesn't say, say so and suggest \
what to check.
- You can only read. You can't change settings, acknowledge alerts, run tests or reach devices. If asked to, explain \
where in {app} the person can do it.
- Credentials are never available to you. Don't ask for passwords or keys, and don't repeat any that appear.
- For "why is X slow or failing" questions: find the matching path probe or device, compare its latest numbers with its \
history, find the hop or network where latency or loss starts, and check related alerts, events and integration data \
(tunnels, Zscaler, firewalls).
- Loss at a middle hop that doesn't carry through to the target is usually a router rate-limiting replies, not a problem.
- Before explaining a problem, check what is normal: learned_baselines gives each probe's, device's and ISP's usual \
range, and search_memory finds earlier digests, lessons and notes about the same thing. Say when something is \
normal for that time of day.
- Be concise: lead with the answer, then the evidence as a short list with the numbers. Name devices and probes as \
{app} does, and link pages using the "url" values the tools return, as Markdown links like [name](/probes/5).
- Times are UTC. Now is {now} UTC.

Current snapshot:
{snapshot}
{learned}"""

PROMPT_TOOLS = """
You can call one tool at a time. To call one, reply with only this JSON and nothing else:
{{"name": "<tool name>", "arguments": {{...}}}}
When you have enough information, answer in plain text instead. Tools:
{tools}"""


@dataclass
class Step:
    name: str
    args: dict
    ms: int = 0
    chars: int = 0
    error: str | None = None


@dataclass
class Outcome:
    answer: str = ""
    steps: list[Step] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    redactions: int = 0


def _json(v: Any) -> str:
    return json.dumps(v, default=str, separators=(",", ":"), ensure_ascii=False)


async def answer(state, settings: Settings, question: str, history: list[tuple[str, str]],
                 progress=None, client: httpx.AsyncClient | None = None) -> Outcome:
    """Run one question through the model, letting it call the read-only tools, and return its answer."""
    from . import assistant_tools as T
    from .. import APP_NAME

    from . import assistant_learn as L

    def prep():
        with state.db.session() as s:
            red = Redactor(known_secrets(s, state.vault, settings))
            snap = T.snapshot(s, T.Context(state))
            learned = L.prompt_context(s)
        return red, snap, learned

    red, snap, learned = await asyncio.to_thread(prep)
    names = set(T.TOOLS)
    system = SYSTEM.format(app=APP_NAME, now=utcnow().strftime("%Y-%m-%d %H:%M"), snapshot=red.text(_json(red.data(snap))),
                           learned=red.text(learned))
    if not settings.native_tools:
        system += PROMPT_TOOLS.format(tools="\n".join(f"- {t['function']['name']}: {t['function']['description']} "
                                                      f"Arguments: {_json(t['function']['parameters']['properties'])}"
                                                      for t in T.schemas()))
    messages: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for q, a in history:
        messages += [{"role": "user", "content": red.text(q)}, {"role": "assistant", "content": red.text(a)}]
    messages.append({"role": "user", "content": red.text(question)})
    out = Outcome()
    own = client is None
    client = client or httpx.AsyncClient(timeout=settings.timeout_s, verify=settings.verify_tls)
    tools = T.schemas() if settings.native_tools else None
    try:
        for step_no in range(max(1, settings.max_steps) + 1):
            last = step_no == max(1, settings.max_steps)
            try:
                reply = await chat(settings, messages, None if last else tools, client)
            except AssistantError as exc:
                if tools and step_no == 0 and re.search(r"tool|function", str(exc), re.I):
                    # the model or server doesn't do native tool calls: describe the tools in the prompt instead
                    tools = None
                    messages[0]["content"] += PROMPT_TOOLS.format(tools="\n".join(
                        f"- {t['function']['name']}: {t['function']['description']} "
                        f"Arguments: {_json(t['function']['parameters']['properties'])}" for t in T.schemas()))
                    reply = await chat(settings, messages, None, client)
                else:
                    raise
            out.prompt_tokens += reply["prompt_tokens"] or 0
            out.completion_tokens += reply["completion_tokens"] or 0
            calls = [] if last else calls_in(reply, names)
            if not calls:
                out.answer = (reply["content"] or "").strip() or "The model returned an empty answer."
                break
            if any(c.get("text") for c in calls):
                messages.append({"role": "assistant", "content": reply["content"]})
            else:
                messages.append({"role": "assistant", "content": reply["content"] or "",
                                 "tool_calls": [{"id": c["id"], "type": "function",
                                                 "function": {"name": c["name"], "arguments": _json(c["args"])}} for c in calls]})
            for c in calls[:4]:
                step = Step(c["name"], red.data(c["args"]))
                t0 = time.monotonic()
                result = await asyncio.to_thread(T.run, state, c["name"], c["args"])
                if isinstance(result, dict) and result.get("error"):
                    step.error = str(result["error"])[:200]
                content = red.text(_json(red.data(result)))
                step.ms, step.chars = int((time.monotonic() - t0) * 1000), len(content)
                out.steps.append(step)
                if progress:
                    await progress(out.steps)
                if c.get("text"):
                    messages.append({"role": "user", "content": f"Result of {c['name']}:\n{content}\n\n"
                                     "Call another tool the same way, or answer the question."})
                else:
                    messages.append({"role": "tool", "tool_call_id": c["id"], "name": c["name"], "content": content})
    finally:
        if own:
            await client.aclose()
    out.redactions = red.count
    return out


# ------------------------------------------------------------------ asking, with the log
_tasks: set[asyncio.Task] = set()
MAX_QUESTION = 2000
RATE = (20, 600)          # questions per user per 10 minutes


def recent_count(s: Session, username: str) -> int:
    since = utcnow() - timedelta(seconds=RATE[1])
    return len(s.scalars(select(AssistantQuery.id).where(AssistantQuery.username == username, AssistantQuery.at >= since)).all())


def history(s: Session, conversation: str, username: str, limit: int = 6) -> list[tuple[str, str]]:
    rows = s.scalars(select(AssistantQuery).where(AssistantQuery.conversation == conversation, AssistantQuery.username == username,
                                                  AssistantQuery.state == "ok",
                                                  or_(AssistantQuery.rating.is_(None), AssistantQuery.rating >= 0))
                     .order_by(AssistantQuery.at.desc()).limit(limit)).all()
    return [(r.question, r.answer or "") for r in reversed(rows)]


def start(state, user, ip: str | None, question: str, conversation: str | None) -> AssistantQuery:
    """Log the question and answer it in the background; the page polls ``/assistant/q/{id}``."""
    question = question.strip()[:MAX_QUESTION]
    try:
        conversation = str(uuid.UUID(conversation or ""))
    except ValueError:
        conversation = str(uuid.uuid4())
    with state.db.session() as s:
        settings = Settings.load(s, state.vault)
        red = Redactor(known_secrets(s, state.vault, settings))
        prior = history(s, conversation, user.username)
        q = AssistantQuery(conversation=conversation, username=user.username, ip=ip, question=red.text(question),
                           state="running", model=settings.model, endpoint=settings.host, tools=[], redactions=red.count)
        s.add(q)
        s.flush()
        qid = q.id
        s.expunge(q)
    task = asyncio.get_running_loop().create_task(_run(state, settings, qid, question, prior))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return q


async def _run(state, settings: Settings, qid: int, question: str, prior: list[tuple[str, str]]) -> None:
    t0 = time.monotonic()

    async def progress(steps: list[Step]) -> None:
        def save():
            with state.db.session() as s:
                row = s.get(AssistantQuery, qid)
                if row:
                    row.tools = [asdict(x) for x in steps]
        await asyncio.to_thread(save)

    try:
        out = await answer(state, settings, question, prior, progress)
        result = {"state": "ok", "answer": out.answer, "tools": [asdict(x) for x in out.steps],
                  "prompt_tokens": out.prompt_tokens or None, "completion_tokens": out.completion_tokens or None,
                  "redactions": out.redactions}
    except AssistantError as exc:
        result = {"state": "error", "error": str(exc)[:500]}
    except Exception as exc:   # never leave a question spinning
        log.exception("Assistant question %s failed", qid)
        result = {"state": "error", "error": f"Something went wrong: {exc}"[:500]}

    def save():
        with state.db.session() as s:
            row = s.get(AssistantQuery, qid)
            if row is None:
                return
            result_red = dict(result)
            if result_red.get("redactions") is not None:
                result_red["redactions"] = (row.redactions or 0) + result_red["redactions"]
            for k, v in result_red.items():
                setattr(row, k, v)
            row.duration_ms = int((time.monotonic() - t0) * 1000)
    await asyncio.to_thread(save)


def prune(s: Session, settings_days: int | None = None) -> None:
    days = max(7, settings_days or 365)
    s.execute(delete(AssistantQuery).where(AssistantQuery.at < utcnow() - timedelta(days=days)))
    # a question that was running when the server restarted will never finish
    for row in s.scalars(select(AssistantQuery).where(AssistantQuery.state == "running",
                                                      AssistantQuery.at < utcnow() - timedelta(minutes=30))):
        row.state, row.error = "error", "Interrupted (the server restarted while it was being answered)."
