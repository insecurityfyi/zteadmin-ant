---
title: AI assistant
summary: Ask questions about the network in plain English, answered by your own self-hosted model, read-only, with secrets kept out and every question logged.
keywords: ai, assistant, llm, chat, ollama, open webui, openwebui, self-hosted, local model, qwen, llama, ask, question, why is it slow, natural language, api key, endpoint, redaction, question log, a1s1
---
# AI assistant

The **Assistant** page lets you ask questions about your network in plain English, for example:

- *Why is the Atlanta path slow?*
- *Which devices went down in the last 24 hours, and are they back?*
- *Are any Zscaler tunnels or FTD site-to-site VPNs down?*
- *How do this week's speed tests compare between ISPs?*

Answers come from **your own model server** (Ollama, Open WebUI, vLLM, LM Studio...), never a public AI service. The
model looks things up in VisCon1, shows which lookups it used above the answer, and links the pages it talks about.
Check the numbers on those pages before acting: a model can be wrong.

## Asking

Type a question and press **Enter** (**Shift+Enter** adds a line). While it works you see the lookups it makes, such
as *path detail* or *alerts*. Follow-up questions in the same conversation remember the earlier ones. **New
conversation** starts fresh. On a server without a GPU an answer can take a minute or two.

## What it can see

The assistant can only **read**. It looks up devices, ports, sensors, alerts, the event log, path probes (hop by hop,
with each probe's 24-hour and 7-day baseline), speed tests, pollers and the data integrations sync, such as Zscaler
locations, tunnels and ZDX scores, or Cisco FTD tunnels and interfaces. It can't change anything, acknowledge
alerts, run tests or connect to devices. If you ask it to, it tells you where in VisCon1 to do it yourself.

## Secrets stay out

The lookups never read passwords, keys, SNMP communities or saved logins. On top of that, everything sent to the
model is checked first: anything that looks like a secret is removed, and so is any copy of a secret VisCon1 stores.
That includes the question itself, if someone pastes a password into it. The answer shows how many secrets were kept
out.

## Setting it up

Admins connect the model under **Settings > AI assistant**:

| Field | What to enter |
| --- | --- |
| Endpoint URL | Open WebUI: `https://your-server/api`. Ollama: `http://host:11434/v1` |
| API key | An Open WebUI API key (**Settings > Account > API keys** in Open WebUI). Ollama needs none. |
| Model | Press **Test connection** to list the models offered, then pick one. `qwen2.5:7b` or `llama3.1:8b` work well. |
| Who can use it | Everyone who can sign in, or administrators only |
| Timeout, lookups per question | How long one model call may take, and how many rounds of lookups it may make |
| Built-in tool calling | Leave on. Turn off only if answers ignore the data: the lookups are then described in the prompt. |

Tick **Turn the assistant on** and save. Public AI services such as OpenAI or Anthropic are refused, and plain
`http://` works only for addresses on your own network. The full walkthrough for Open WebUI, including the API key,
context length and nginx, is in `docs/assistant.md` in the repository.

## The question log

**Administration > Assistant log** lists every question: who asked and from where, the question as it was sent,
each lookup the model made with its arguments, the answer, the model, the time taken and how many secrets were
removed. Filter by user and open a row to see everything. The log is kept for 365 days by default, adjustable under
the assistant settings.

## When it goes wrong

| Message | What to do |
| --- | --- |
| Not set up yet | An admin connects a model under Settings > AI assistant. |
| Refused the API key | Make a new key in Open WebUI, and check API keys are turned on there. |
| Didn't answer within the timeout | Use a smaller model or raise the timeout. |
| Couldn't reach the server | Check DNS, the firewall, and that the model server allows VisCon1's address. |
| The answer misses obvious data | Raise the model's context length to 16k in Open WebUI (Workspace > Models > Advanced Params). |
