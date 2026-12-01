"""AI assistant pages: the chat, its settings (under Settings) and the question log (under Administration)."""
from __future__ import annotations

import json

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import func, select

from . import assistant, events
from .db import get_setting, set_setting
from .assistant import AssistantError, Settings, endpoint_problem
from .models import AssistantQuery
from .web import _who, back, flash, render, st

router = APIRouter(include_in_schema=False)

MODELS_SETTING = "assistant_models"


def offered_models(s) -> list[str]:
    """The model names the endpoint offered at the last Test connection (for the Settings picker)."""
    try:
        ids = json.loads(get_setting(s, MODELS_SETTING) or "[]")
    except ValueError:
        return []
    return [str(i) for i in ids] if isinstance(ids, list) else []

EXAMPLES = [
    "Is anything wrong on the network right now?",
    "Why is the Atlanta path slow?",
    "Which devices went down in the last 24 hours, and are they back?",
    "Are any Zscaler tunnels or FTD site-to-site VPNs down?",
    "How do this week's speed tests compare between ISPs?",
]


def _ip(request: Request) -> str | None:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


def _load(request: Request) -> Settings:
    with st(request).db.session() as s:
        return Settings.load(s, st(request).vault)


@router.get("/assistant", response_class=HTMLResponse)
def page(request: Request, q: str = ""):
    cfg = _load(request)
    me = request.state.user
    return render(request, "assistant.html", {"cfg": cfg, "allowed": cfg.allowed(me), "examples": EXAMPLES,
                                              "prefill": q[:assistant.MAX_QUESTION], "section": "assistant"})


@router.post("/assistant/ask")
async def ask(request: Request):
    me = request.state.user
    try:
        body = await request.json()
    except ValueError:
        body = {}
    question = str((body or {}).get("question") or "").strip()
    cfg = _load(request)
    if not cfg.ready:
        return JSONResponse({"detail": "The assistant isn't set up yet. An admin can connect it under Settings > AI assistant."}, 409)
    if not cfg.allowed(me):
        return JSONResponse({"detail": "The assistant is limited to administrators."}, 403)
    if not question:
        return JSONResponse({"detail": "Type a question."}, 400)
    with st(request).db.session() as s:
        if assistant.recent_count(s, me.username) >= assistant.RATE[0]:
            return JSONResponse({"detail": f"That's {assistant.RATE[0]} questions in 10 minutes. Wait a few minutes."}, 429)
    q = assistant.start(st(request), me, _ip(request), question, str((body or {}).get("conversation") or ""))
    return {"id": q.id, "conversation": q.conversation}


def _row(q: AssistantQuery) -> dict:
    return {"id": q.id, "state": q.state, "question": q.question, "answer": q.answer, "error": q.error,
            "tools": [{"name": t.get("name"), "args": t.get("args"), "error": t.get("error")} for t in (q.tools or [])],
            "model": q.model, "duration_ms": q.duration_ms, "redactions": q.redactions}


@router.get("/assistant/q/{qid}")
def question(request: Request, qid: int):
    me = request.state.user
    with st(request).db.session() as s:
        q = s.get(AssistantQuery, qid)
        if q is None or (q.username != me.username and me.role != "admin"):
            raise HTTPException(404)
        return _row(q)


@router.get("/assistant/conversation/{conv}")
def conversation(request: Request, conv: str):
    """The current user's questions in one conversation, so a reload keeps the chat."""
    me = request.state.user
    with st(request).db.session() as s:
        rows = s.scalars(select(AssistantQuery).where(AssistantQuery.conversation == conv[:36],
                                                      AssistantQuery.username == me.username)
                         .order_by(AssistantQuery.at).limit(40)).all()
        return {"items": [_row(q) for q in rows]}


# ------------------------------------------------------------------ settings (admin: every POST is admin-only)
@router.post("/settings/assistant")
def save_settings(request: Request, enabled: str = Form(""), base_url: str = Form(""), api_key: str = Form(""),
                  clear_key: str = Form(""), model: str = Form(""), verify_tls: str = Form(""), timeout_s: int = Form(180),
                  max_steps: int = Form(6), access: str = Form("everyone"), log_days: int = Form(365),
                  native_tools: str = Form("")):
    base_url = base_url.strip().rstrip("/")
    with st(request).db.session() as s:
        cfg = Settings.load(s, st(request).vault)
        problem = endpoint_problem(base_url) if (base_url or enabled) else None
        if problem:
            flash(request, problem, "warn")
            return back("/settings#assistant")
        cfg.enabled = bool(enabled)
        cfg.base_url = base_url
        if clear_key:
            cfg.api_key = ""
        elif api_key.strip():
            cfg.api_key = api_key.strip()
        cfg.model = model.strip()[:120]
        cfg.verify_tls = bool(verify_tls)
        cfg.timeout_s = max(15, min(900, timeout_s))
        cfg.max_steps = max(1, min(12, max_steps))
        cfg.access = access if access in ("everyone", "admins") else "everyone"
        cfg.log_days = max(7, min(3650, log_days))
        cfg.native_tools = bool(native_tools)
        if cfg.enabled and not cfg.model:
            flash(request, "Pick a model before turning the assistant on. Use Test connection to list them.", "warn")
            cfg.enabled = False
        cfg.save(s, st(request).vault)
        events.log(s, "config", f"AI assistant settings changed by {_who(request)} (endpoint {cfg.host or 'none'}, "
                   f"model {cfg.model or 'none'}, {'on' if cfg.enabled else 'off'})", "info", username=_who(request))
    flash(request, f"AI assistant {'on' if cfg.enabled else 'off'}" + (f", using {cfg.model} at {cfg.host}." if cfg.model else "."))
    return back("/settings#assistant")


@router.post("/settings/assistant/test")
async def test_settings(request: Request):
    """Try the endpoint as typed in the form (the saved key is used when the key field is empty). Saves nothing."""
    cfg = _load(request)
    form = await request.form()
    cfg.base_url = str(form.get("base_url") or cfg.base_url).strip().rstrip("/")
    cfg.model = str(form.get("model") or "").strip() or cfg.model
    cfg.verify_tls = bool(form.get("verify_tls")) if "base_url" in form else cfg.verify_tls
    if str(form.get("api_key") or "").strip():
        cfg.api_key = str(form.get("api_key")).strip()
    problem = endpoint_problem(cfg.base_url)
    if problem:
        flash(request, problem, "warn")
        return back("/settings#assistant")
    try:
        models = await assistant.list_models(cfg)
    except AssistantError as exc:
        flash(request, f"Test failed: {exc}", "warn")
        return back("/settings#assistant")
    # Kept in the database, not the sign-in cookie: a long model list there pushed the cookie past nginx's
    # header limit ("400 Request Header Or Cookie Too Large") and locked the browser out.
    with st(request).db.session() as s:
        set_setting(s, MODELS_SETTING, json.dumps([str(m["id"])[:200] for m in models][:200]))
    request.session.pop("assistant_models", None)
    ids = [m["id"] for m in models]
    msg = f"Connected to {cfg.host}: {len(models)} model{'s' if len(models) != 1 else ''} offered."
    kind = "ok"
    if cfg.model and cfg.model not in ids:
        msg += f" The chosen model {cfg.model} isn't one of them."
        kind = "warn"
    chosen = next((m for m in models if m["id"] == cfg.model), None)
    if chosen and chosen["owned_by"] == "openai" and "/api" in cfg.base_url:
        msg += (" Open WebUI lists the chosen model under an OpenAI-style connection, not Ollama. Make sure that "
                "connection points at your own server, or pick an Ollama model.")
        kind = "warn"
    flash(request, msg, kind)
    return back("/settings#assistant")


# ------------------------------------------------------------------ the log (admin)
@router.get("/admin/assistant", response_class=HTMLResponse)
def log_page(request: Request, user: str = "", page: int = 1):
    page = max(1, page)
    with st(request).db.session() as s:
        q = select(AssistantQuery)
        if user:
            q = q.where(AssistantQuery.username == user)
        total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
        rows = s.scalars(q.order_by(AssistantQuery.at.desc()).offset((page - 1) * 50).limit(50)).all()
        users = [u for u in s.scalars(select(AssistantQuery.username).distinct()) if u]
        cfg = Settings.load(s, st(request).vault)
    return render(request, "assistant_log.html", {"rows": rows, "total": total, "page": page, "user": user,
                                                  "users": sorted(users), "cfg": cfg, "section": "admin"})
