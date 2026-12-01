# AI assistant (self-hosted model)

VisCon1 can answer questions about your network in plain English, such as *"Why is the Atlanta path slow?"* or
*"Are any Zscaler tunnels or FTD VPNs down?"*, using **your own model**. Nothing goes to a public AI service: VisCon1
refuses endpoints such as OpenAI, Anthropic, Azure OpenAI, Google, Bedrock or OpenRouter, so questions and network
data stay on servers you run.

It works with anything that speaks the OpenAI chat API: **Open WebUI** (`https://host/api`), **Ollama**
(`http://host:11434/v1`), vLLM, LM Studio or llama.cpp's server. This page sets it up against the Ollama + Open WebUI
server on **a1s1** (`https://a1s1.perrego.net`), from VisCon1 on **vc1**.

## What the model can and can't do

The model never gets database access. It gets twelve fixed, **read-only** lookups
(`linkwatch/server/assistant_tools.py`) and chooses which to call:

| Lookup | What it returns |
| --- | --- |
| `network_overview` | Devices by status, open alerts, pollers, integrations and probes |
| `search_devices`, `device_detail`, `device_history` | Devices, their ports, sensors, neighbours, alerts, events, CPU/memory/latency/loss history |
| `list_alerts`, `recent_events` | Alerts and the event log |
| `list_path_probes`, `path_probe_detail` | Every probe's latest run, and one probe hop by hop with its 24 h and 7 day baseline, route changes and tunnels |
| `speed_tests`, `list_pollers` | Speed tests per ISP, poller state |
| `list_integrations`, `integration_data` | Integration status and their synced data (Zscaler ZIA/ZPA/ZDX/ZCC, FTD devices/tunnels/interfaces/HA, Meraki, UniFi...) |

None of them can change anything, run a test, reach a device or call another service, and none reads an encrypted
column (integration logins, SNMP communities, saved SSH logins, API keys, alert transport settings).

### Guardrails

* **Self-hosted only.** Public AI hosts are refused when the endpoint is saved. Plain `http://` is allowed only for
  loopback and private addresses (`10.x`, `192.168.x`, `*.lan`...). Logins in the URL are refused. Only admins can
  change the settings.
* **No secrets out.** Everything bound for the model goes through a redactor first: the question and the
  conversation history, the snapshot in the system prompt and every lookup result. It blanks fields whose name looks
  like a secret (`password`, `token`, `psk`, `community`, `api_key`...), strips token-shaped strings (PEM private keys,
  `Bearer ...`, JWTs, long random strings, `password=...`), and replaces **every secret VisCon1 holds**, decrypted
  just for the comparison, wherever it appears. A secret pasted into a question is removed too.
* **Every question is logged** in **Administration > Assistant log**: who asked, from which address, the question
  (as sent, after redaction), each lookup with its arguments, the answer, the model, endpoint host, tokens, time
  taken and how many secrets were removed. Kept 365 days by default.
* **Read-only users** can use it if you allow them, since it only shows what they can already see. It can be limited
  to admins. Each person is limited to 20 questions per 10 minutes.
* The API key is stored encrypted with the server's key, shown masked, and never put in a prompt.

## Setting it up on a1s1 and vc1

The model server is already running on a1s1: Ollama on `127.0.0.1:11434` and Open WebUI on `127.0.0.1:3000`,
behind nginx with a Let's Encrypt certificate. VisCon1 on vc1 calls **Open WebUI's API over HTTPS** with an API key.
Nothing new opens on a1s1: Ollama stays on localhost, and vc1 uses the same port 443 your browser does.

### 1. On a1s1: give the model enough context

Ollama's default context window (2,048 or 4,096 tokens, depending on version) is too small for the lookups, and it
cuts the prompt silently when it overflows. Give the model you'll use 16k:

* In Open WebUI: **Workspace > Models**, edit the model (say `qwen2.5:7b`), **Advanced Params > Context Length** =
  `16384`, and save. **Or** server-wide, for every model:

  ```
  sudo systemctl edit ollama
  # add these two lines, save, then:
  #   [Service]
  #   Environment="OLLAMA_CONTEXT_LENGTH=16384"
  sudo systemctl restart ollama
  ```

**Which model:** `qwen2.5:7b` is the best of the ones the setup script installs at calling lookups and reading
numbers. `llama3.1:8b` works too. `llama3.2:3b` answers faster but makes more mistakes. On a CPU-only server an
answer with three or four lookups can take a minute or two. That's fine: the page waits, and the timeout is
adjustable.

### 2. On a1s1: make an API key for VisCon1

Best is a separate Open WebUI account just for VisCon1, so its key can be revoked on its own and does nothing else:

1. **Admin Panel > Settings > General**: turn on **Enable API Keys**.
2. **Admin Panel > Users**: add a user, for example `viscon1@perrego.net`, role **User**. Under **Admin Panel >
   Users > Groups** (or the default permissions), allow **API Keys** for that user.
3. Give it the model: **Workspace > Models**, edit `qwen2.5:7b`, and under **Access** add that user, or make the
   model public to your users.
4. Sign in as that user (a private window helps), go to **Settings > Account > API keys**, then **Create new secret
   key**. Copy the `sk-...` key.

Using your own admin account's key works too, but then the key can do anything you can.

**Recommended:** let API keys reach only the two endpoints VisCon1 uses, so a leaked key can't read chats or change
settings. Add these to Open WebUI's environment (in the setup script's env file or the container's `-e` flags), then
restart Open WebUI:

```
ENABLE_API_KEY_ENDPOINT_RESTRICTIONS=true
API_KEY_ALLOWED_ENDPOINTS=/api/chat/completions,/api/models
```

### 3. On a1s1: let vc1 through nginx

If you ran the setup script's `--open` step, `https://a1s1.perrego.net` is already reachable and there's nothing to
do. If you kept the site locked to certain addresses (`/etc/nginx/snippets/llm-access.conf`), add vc1's public
address **above** the `deny all;` line, then reload:

```
sudo nano /etc/nginx/snippets/llm-access.conf     # add:  allow <vc1 public IP>;
sudo nginx -t && sudo systemctl reload nginx
```

nginx's `proxy_read_timeout 15m` in the LLM site already covers slow answers.

Check it from **vc1** (replace the key):

```
curl -sS https://a1s1.perrego.net/api/models -H "Authorization: Bearer sk-..." | head -c 400; echo
```

You should see JSON listing the models, with `"owned_by":"ollama"`. A 401 means the key is wrong or API keys are off.
A 403 page from nginx means vc1's address isn't allowed yet.

**Keep data in-house:** in Open WebUI's **Admin Panel > Settings > Connections**, make sure no OpenAI or other
cloud connection is turned on. Otherwise a model name could resolve to a cloud model. VisCon1's **Test connection**
warns if the chosen model comes from an OpenAI-style connection rather than Ollama.

### 4. In VisCon1

**Settings > AI assistant**:

| Field | Value |
| --- | --- |
| Endpoint URL | `https://a1s1.perrego.net/api` |
| API key | the `sk-...` key from step 2 |
| Model | `qwen2.5:7b` (press **Test connection** to list what's offered) |
| Who can use it | Everyone, or administrators only |
| Use the model's built-in tool calling | On (see below) |
| Check the endpoint's TLS certificate | On |

Tick **Turn the assistant on** and **Save**. **Assistant** appears in the menu.

### If answers ignore the data

Some models and some Open WebUI versions don't pass native tool calls through. VisCon1 then automatically falls
back to describing the lookups in the prompt, and understands a lookup written as JSON in the reply. If answers still
don't use the data, untick **Use the model's built-in tool calling**. As a last resort, point VisCon1 straight at
Ollama over a private link (WireGuard or an SSH tunnel from vc1 to `127.0.0.1:11434`) with
`http://<private address>:11434/v1` and no key. **Never** open port 11434 to the internet: Ollama has no
authentication.

## Troubleshooting

| What you see | Fix |
| --- | --- |
| "is a public AI service" | Use your own server's URL. |
| "refused the API key (401)" | Make a new key; check **Enable API Keys** and the user's API key permission. |
| "Nothing answers at ... (404)" | Open WebUI's URL ends in `/api`, Ollama's in `/v1`. |
| "didn't answer within 180 seconds" | Use a smaller model, raise the timeout, or check `ollama ps` on a1s1 for a model stuck loading. |
| Answers miss things or stop mid-way | Raise the model's context length (step 1). |
| "Couldn't reach a1s1..." | DNS, the firewall, or vc1's address in `llm-access.conf`. |

Code: `linkwatch/server/assistant.py` (settings, guardrails, model calls, log), `assistant_tools.py` (lookups),
`assistant_views.py` (pages), `static/assistant.js` (chat). Tests: `tests/linkwatch/test_assistant.py`.
