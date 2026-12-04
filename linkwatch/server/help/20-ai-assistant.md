---
title: AI assistant
summary: Ask questions about the network in plain English, answered by your own self-hosted model, read-only, with secrets kept out and every question logged.
keywords: insights, digest, lessons, learn, baseline, normal, memory, remember, thumbs, qwen3.5, local model, linkwatch-ollama, ai, assistant, llm, chat, ollama, open webui, openwebui, self-hosted, local model, qwen, llama, ask, question, why is it slow, natural language, api key, endpoint, redaction, question log, a1s1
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

## What it has learned

**Assistant > What it has learned** shows how the assistant learns from your telemetry. The model itself isn't
retrained. Instead:

- **What's normal**: each path probe's usual latency by hour of day and its usual loss, and each ISP's usual speed
  test results, worked out from history. The assistant checks these before calling something slow.
- **Digests**: every hour the model summarises what happened (new alerts, unusual path latency or loss, route
  changes, slow speed tests, failing integrations). A quiet hour is noted without using the model. Once a day it
  writes a **daily digest**.
- **Lessons**: the daily digest can propose up to three recurring patterns, such as "Atlanta latency rises every
  weekday morning". Each shows how many days it was found. Admins **Confirm** the right ones, and the assistant then
  reads them before every answer. **Reject** removes one for good.
- **Notes**: admins can add things to remember, such as which ISP a site uses or planned work. The assistant reads
  them before every answer.
- **👍 and 👎** under an answer: a helpful answer is remembered and can be found later. A wrong one is left out of
  what the assistant sees next in that conversation.

Search box: finds anything in the digests, lessons, notes and helpful answers.

## Setting it up

Admins connect the model under **Settings > AI assistant**:

| Field | What to enter |
| --- | --- |
| Endpoint URL | Open WebUI: `https://your-server/api`. Ollama: `http://host:11434/v1` |
| API key | An Open WebUI API key (**Settings > Account > API keys** in Open WebUI). Ollama needs none. |
| Model | Press **Test connection** to list the models offered, then pick one. `qwen2.5:7b` or `llama3.1:8b` work well. |
| Who can use it | Everyone who can sign in, or administrators only |
| Timeout, lookups per question | How long one model call may take, and how many rounds of lookups it may make |
| Let reasoning models think | Off by default: Qwen 3.5 answers better with it, but several times slower without a GPU. |
| Learning from telemetry | Digests on or off, how often, and the hour (UTC) of the daily digest. |
| Built-in tool calling | Leave on. Turn off only if answers ignore the data: the lookups are then described in the prompt. |

To run the model on the VisCon1 server itself, an admin runs `deploy/enable-local-llm.sh` there once (it installs
Ollama with `qwen3.5:4b` in its own container, capped at 6 GB of memory), then enters the endpoint
`http://linkwatch-ollama:11434/v1` with no API key.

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
