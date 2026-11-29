# Self-hosted LLM server (Ubuntu 26.04 LTS, no GPU)

`deploy/llm/setup-ubuntu-llm.sh` turns a freshly imaged Ubuntu 26.04 LTS VPS (24.04 works too) into a private chat server:
**Ollama** runs the models, **Open WebUI** is the chat page, and **nginx** puts TLS in front. It uses the
same security baseline as VisCon1 (`deploy/harden-el10.sh`).

> **Before you reimage the old utilz server:** it is VisCon1's rollback. Wait until the pollers point at
> vc1 and the archive export (`deploy/migrate/export.sh`) is saved on your NAS. Reimaging wipes it for good.

## What you get

| | |
|---|---|
| Open to the internet | 22 (SSH, keys only), 80 and 443 (nginx). Everything else is closed by ufw. |
| SSH | Keys only, no root login, `AllowUsers aperrego` |
| fail2ban | SSH jail, 5 tries then 1 hour ban. Never bans vc1 (129.121.160.238) or addresses in `LLM_FAIL2BAN_IGNORE` |
| Updates | unattended-upgrades for Ubuntu security fixes; Open WebUI and Ollama update Sundays 04:00 (`llm-update.timer`) |
| Ollama | `127.0.0.1:11434` only, one model loaded at a time |
| Open WebUI | Docker, `127.0.0.1:3000` only. Locked behind nginx (403) until you create the admin account |
| Login | Open WebUI accounts; new sign-ups wait for admin approval. Optional "Sign in with Microsoft" (Entra ID) |
| Extras | network sysctls, journald capped at 1 GB, 8 GB swap file if there is none, login rate limit in nginx |

Models are picked from RAM unless you set `LLM_MODELS`: under 7 GB gets `llama3.2:3b`; 7 GB or more adds
`qwen2.5:7b`; 14 GB or more adds `llama3.1:8b`. On CPU only, expect a 3B model to answer at a few words a
second and a 7 to 8B model at roughly half that. More RAM and more cores help most.

## Run it

1. **Reimage** the VPS in Bluehost with **Ubuntu 26.04 LTS** and add your SSH public key in the panel (or set a
   root password and use `ssh-copy-id` afterwards).
2. **DNS:** point `llm.perrego.net` (or the name you want) at the server's IP. In Cloudflare use
   *DNS only* (grey cloud) so Let's Encrypt can reach it.
3. **SSH in as root and run:**

   ```bash
   apt-get update && apt-get -y install git
   git clone https://github.com/insecurityfyi/zteadmin-ant /root/zteadmin-ant
   bash /root/zteadmin-ant/deploy/llm/setup-ubuntu-llm.sh aperrego llm.perrego.net you@example.com
   ```

   It takes 10 to 20 minutes, mostly downloading models. If it stops, fix the problem and run it again.
   When it creates `aperrego`, set a password for sudo: `passwd aperrego`.
4. **Before closing the root session,** open a second terminal and check `ssh aperrego@llm.perrego.net`
   works. Root login and passwords are now off.
5. **Create your admin account** through an SSH tunnel (the public page is still locked):

   ```bash
   ssh -L 3000:127.0.0.1:3000 aperrego@llm.perrego.net
   ```

   Open <http://localhost:3000> and sign up. The first account becomes the admin.
6. **Unlock the public page:**

   ```bash
   sudo bash /root/zteadmin-ant/deploy/llm/setup-ubuntu-llm.sh aperrego llm.perrego.net you@example.com --open
   ```

   Then in Open WebUI go to **Admin Panel > Settings > General** and turn off **Enable New Sign Ups**.

## Options

Set these in front of the command, for example `LLM_MODELS="qwen2.5:7b" bash setup-ubuntu-llm.sh ...`:

| Variable | Meaning |
|---|---|
| `LLM_MODELS` | Models to pull, space separated (see <https://ollama.com/library>) |
| `LLM_FAIL2BAN_IGNORE` | Extra IPs or ranges fail2ban never bans, such as your home IP |
| `LLM_ALLOW_USERS` | SSH logins allowed (default: the deploy user) |
| `LLM_AUTO_REBOOT=1` | Reboot at 04:30 when a security update needs it |
| `LLM_ENTRA_TENANT_ID`, `LLM_ENTRA_CLIENT_ID`, `LLM_ENTRA_CLIENT_SECRET` | Turn on "Sign in with Microsoft" |

## Sign in with Microsoft (Entra ID)

1. In Entra: **App registrations > New registration**, single tenant. Redirect URI (Web):
   `https://llm.perrego.net/oauth/microsoft/callback`.
2. **Certificates & secrets > New client secret.** Copy the value.
3. In **Enterprise applications** open the same app, set **Assignment required = Yes**, and assign only the
   users who should get in. Without this, anyone in your tenant can sign in.
4. Run the script again with the three values:

   ```bash
   sudo LLM_ENTRA_TENANT_ID=... LLM_ENTRA_CLIENT_ID=... LLM_ENTRA_CLIENT_SECRET=... \
     bash /root/zteadmin-ant/deploy/llm/setup-ubuntu-llm.sh aperrego llm.perrego.net you@example.com
   ```

   New Microsoft sign-ins land as *pending* until you approve them in the Admin Panel. If your Entra email
   matches your admin account's email, the two are merged.

## Day to day

| Task | Command |
|---|---|
| Add a model | `ollama pull mistral:7b` (it appears in Open WebUI right away) |
| Remove a model | `ollama rm llama3.1:8b` |
| See what is loaded and memory use | `ollama ps` |
| Update now | `sudo llm-update` |
| Logs | `journalctl -u open-webui -n 100`, `journalctl -u ollama -n 100` |
| Who fail2ban banned | `sudo fail2ban-client status sshd`; unban: `sudo fail2ban-client set sshd unbanip <ip>` |
| Restart | `sudo systemctl restart ollama open-webui` |

**Back up** `/etc/open-webui/open-webui.env` (its secret key signs every login) and the Docker volume
`open-webui` (users and chat history): `docker run --rm -v open-webui:/d -v $PWD:/b alpine tar czf /b/open-webui.tgz -C /d .`
