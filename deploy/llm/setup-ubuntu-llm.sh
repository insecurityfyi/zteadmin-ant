#!/usr/bin/env bash
# Turn a fresh Ubuntu 26.04 (or 24.04) VPS (no GPU) into a private LLM server: Ollama + Open WebUI behind nginx/TLS,
# with the same security baseline as the VisCon1 servers. Run as root on the freshly imaged server:
#
#   apt-get update && apt-get -y install git
#   git clone https://github.com/insecurityfyi/zteadmin-ant /root/zteadmin-ant
#   bash /root/zteadmin-ant/deploy/llm/setup-ubuntu-llm.sh aperrego llm.perrego.net you@example.com
#
# Options (environment variables):
#   LLM_MODELS="llama3.2:3b qwen2.5:7b"   models to pull (default: picked from the server's RAM)
#   LLM_FAIL2BAN_IGNORE="1.2.3.4 5.6.7.0/24"   extra addresses fail2ban never bans (vc1 is always included)
#   LLM_ALLOW_USERS="aperrego admin2"   SSH logins allowed (default: the deploy user)
#   LLM_AUTO_REBOOT=1                   reboot at 04:30 when an update needs it
#   LLM_ENTRA_TENANT_ID / LLM_ENTRA_CLIENT_ID / LLM_ENTRA_CLIENT_SECRET   "Sign in with Microsoft" (Entra ID)
#
# Safe to run again. Step-by-step context: docs/llm-server.md.
#
# What ends up listening on the internet: 22 (SSH, keys only), 80 and 443 (nginx). Ollama (11434) and
# Open WebUI (3000) listen on 127.0.0.1 only, and the web UI stays locked (403) until you create the
# admin account through an SSH tunnel and run this script again with --open.
set -euo pipefail
trap 'echo "!! Stopped at line $LINENO: $BASH_COMMAND (safe to re-run after fixing)" >&2' ERR
export DEBIAN_FRONTEND=noninteractive

DEPLOY_USER="${1:-aperrego}"
DOMAIN="${2:-llm.perrego.net}"
EMAIL="${3:-}"
OPEN=0
for a in "${@:4}"; do
  case "$a" in
    --open) OPEN=1 ;;
    *) echo "Unknown option: $a" >&2; exit 1 ;;
  esac
done
ALLOW_USERS="${LLM_ALLOW_USERS:-$DEPLOY_USER}"
VC1_IP="129.121.160.238"     # VisCon1 (vc1.perrego.net): never ban it
WEBUI_PORT=3000
ACCESS_FILE=/etc/nginx/snippets/llm-access.conf

[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
. /etc/os-release
[[ "$ID" == "ubuntu" ]] || { echo "This script is for Ubuntu (found $PRETTY_NAME)." >&2; exit 1; }
case "$VERSION_ID" in
  26.04|24.04) ;;
  *) echo "    Note: written for Ubuntu 26.04 and 24.04 LTS, found $VERSION_ID. Continuing." ;;
esac

# --open: only unlock the web UI (after the admin account exists), then stop.
if [[ "$OPEN" == "1" ]]; then
  [[ -f "$ACCESS_FILE" ]] || { echo "Run the full setup first (without --open)." >&2; exit 1; }
  echo "# Written by deploy/llm/setup-ubuntu-llm.sh --open: web UI open to everyone (Open WebUI login still required)" > "$ACCESS_FILE"
  nginx -t && systemctl reload nginx
  echo "Web UI unlocked: https://$DOMAIN"
  echo "Now, in Open WebUI: Admin Panel > Settings > General > turn OFF 'Enable New Sign Ups'."
  exit 0
fi

echo "==> Building $DOMAIN on $PRETTY_NAME"

echo "==> 1/11 Deploy user $DEPLOY_USER"
if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash -G sudo "$DEPLOY_USER"
  echo "    Created $DEPLOY_USER. Give it a password for sudo now:  passwd $DEPLOY_USER"
fi
usermod -aG sudo "$DEPLOY_USER"
HOME_DIR="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
if [[ ! -s "$HOME_DIR/.ssh/authorized_keys" && -s /root/.ssh/authorized_keys ]]; then
  install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$HOME_DIR/.ssh"
  install -m 600 -o "$DEPLOY_USER" -g "$DEPLOY_USER" /root/.ssh/authorized_keys "$HOME_DIR/.ssh/authorized_keys"
  echo "    Copied root's SSH keys to $DEPLOY_USER"
fi

echo "==> 2/11 Packages"
apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade
apt-get -y -q install ufw fail2ban python3-systemd nginx certbot python3-certbot-nginx \
  unattended-upgrades apt-listchanges needrestart docker.io curl ca-certificates openssl zstd chrony >/dev/null
systemctl enable --now docker chrony >/dev/null

echo "==> 3/11 Firewall (ufw): SSH, HTTP and HTTPS in; everything else closed"
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null
# Docker can open published ports around ufw. Nothing here publishes a port (Open WebUI uses the host
# network on 127.0.0.1), but say so if that ever changes.
ufw status | sed 's/^/    /'

echo "==> 4/11 fail2ban for SSH (never bans: $VC1_IP ${LLM_FAIL2BAN_IGNORE:-})"
cat > /etc/fail2ban/jail.d/sshd.local <<JAIL
# Written by deploy/llm/setup-ubuntu-llm.sh
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 $VC1_IP ${LLM_FAIL2BAN_IGNORE:-}
[sshd]
enabled = true
backend = systemd
maxretry = 5
findtime = 10m
bantime = 1h
JAIL
systemctl enable fail2ban >/dev/null
systemctl restart fail2ban

echo "==> 5/11 SSH: keys only, no root login, only $ALLOW_USERS"
KEYS="$HOME_DIR/.ssh/authorized_keys"
if [[ -s "$KEYS" ]] && grep -qE '^(ssh-|ecdsa-|sk-)' "$KEYS"; then
  chmod 700 "$HOME_DIR/.ssh"; chmod 600 "$KEYS"; chown -R "$DEPLOY_USER": "$HOME_DIR/.ssh"
  # sshd keeps the first value it reads and reads drop-ins in name order, so 10- wins over the
  # 50-cloud-init.conf that Ubuntu cloud images use to turn passwords back on.
  cat > /etc/ssh/sshd_config.d/10-llm-hardening.conf <<CONF
# Written by deploy/llm/setup-ubuntu-llm.sh
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
AllowUsers $ALLOW_USERS
CONF
  chmod 600 /etc/ssh/sshd_config.d/10-llm-hardening.conf
  sshd -t
  systemctl try-reload-or-restart ssh
  echo "    Done. Before closing this session, check a NEW one works: ssh $DEPLOY_USER@<this server>"
  passwd -S "$DEPLOY_USER" 2>/dev/null | grep -qE ' P ' \
    || echo "    Note: $DEPLOY_USER has no password, so sudo will not work. Set one: passwd $DEPLOY_USER"
else
  echo "    SKIPPED: $KEYS has no SSH key yet. Add yours (ssh-copy-id $DEPLOY_USER@<server>), then run this again."
fi

echo "==> 6/11 Automatic security updates (unattended-upgrades)"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<CONF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
CONF
if [[ "${LLM_AUTO_REBOOT:-0}" == "1" ]]; then
  printf 'Unattended-Upgrade::Automatic-Reboot "true";\nUnattended-Upgrade::Automatic-Reboot-Time "04:30";\n' \
    > /etc/apt/apt.conf.d/52llm-reboot
  echo "    On, with a reboot at 04:30 server time when an update needs it."
else
  rm -f /etc/apt/apt.conf.d/52llm-reboot
  echo "    On. No automatic reboot (LLM_AUTO_REBOOT=1 turns it on); check with: cat /var/run/reboot-required"
fi
systemctl enable --now unattended-upgrades >/dev/null

echo "==> 7/11 Kernel network settings, journal cap, swap"
cat > /etc/sysctl.d/90-llm-hardening.conf <<CONF
# Written by deploy/llm/setup-ubuntu-llm.sh. ip_forward is left alone (Docker manages it).
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
vm.swappiness = 10
CONF
sysctl -q --system
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=1G\n' > /etc/systemd/journald.conf.d/10-llm.conf
systemctl restart systemd-journald
# A small swap file stops the kernel killing Ollama when a model plus the web UI briefly outgrow RAM.
if [[ -z "$(swapon --noheadings)" ]]; then
  fallocate -l 8G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  echo "    Added an 8 GB swap file"
fi

echo "==> 8/11 Ollama (127.0.0.1:11434 only)"
if ! command -v ollama >/dev/null; then
  curl -fsSL https://ollama.com/install.sh -o /tmp/ollama-install.sh
  sh /tmp/ollama-install.sh
  rm -f /tmp/ollama-install.sh
fi
mkdir -p /etc/systemd/system/ollama.service.d
cat > /etc/systemd/system/ollama.service.d/10-llm.conf <<UNIT
# Written by deploy/llm/setup-ubuntu-llm.sh
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
Environment="OLLAMA_KEEP_ALIVE=30m"
UNIT
systemctl daemon-reload
systemctl enable ollama >/dev/null
systemctl restart ollama
for _ in $(seq 1 30); do curl -fs http://127.0.0.1:11434/api/version >/dev/null && break; sleep 1; done
echo "    $(ollama --version 2>/dev/null | tail -1)"

echo "==> 9/11 Models"
RAM_GB=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 / 1024 ))
if [[ -n "${LLM_MODELS:-}" ]]; then
  MODELS="$LLM_MODELS"
elif (( RAM_GB >= 14 )); then
  MODELS="llama3.2:3b qwen2.5:7b llama3.1:8b"
elif (( RAM_GB >= 7 )); then
  MODELS="llama3.2:3b qwen2.5:7b"
else
  MODELS="llama3.2:3b"
fi
echo "    ${RAM_GB} GB RAM, $(nproc) CPUs: pulling $MODELS"
for m in $MODELS; do
  ollama pull "$m" >/dev/null && echo "    pulled $m" || echo "    !! could not pull $m (try later: ollama pull $m)" >&2
done

echo "==> 10/11 Open WebUI (127.0.0.1:$WEBUI_PORT only, Docker)"
install -d -m 700 /etc/open-webui
ENV_FILE=/etc/open-webui/open-webui.env
if [[ ! -f "$ENV_FILE" ]]; then
  umask 077
  cat > "$ENV_FILE" <<ENV
# Written once by deploy/llm/setup-ubuntu-llm.sh. Back this file up: WEBUI_SECRET_KEY signs every login.
HOST=127.0.0.1
PORT=$WEBUI_PORT
OLLAMA_BASE_URL=http://127.0.0.1:11434
WEBUI_URL=https://$DOMAIN
WEBUI_SECRET_KEY=$(openssl rand -hex 32)
# New sign-ups wait for an admin to approve them. Turn sign-ups off in the Admin Panel once your account exists.
DEFAULT_USER_ROLE=pending
ENABLE_COMMUNITY_SHARING=false
ENABLE_VERSION_UPDATE_CHECK=false
ANONYMIZED_TELEMETRY=false
DO_NOT_TRACK=true
SCARF_NO_ANALYTICS=true
ENV
  umask 022
fi
# Entra ID ("Sign in with Microsoft"): added or refreshed whenever the three values are given.
if [[ -n "${LLM_ENTRA_TENANT_ID:-}" && -n "${LLM_ENTRA_CLIENT_ID:-}" && -n "${LLM_ENTRA_CLIENT_SECRET:-}" ]]; then
  sed -i '/^# Entra ID/d; /^MICROSOFT_/d; /^ENABLE_OAUTH_SIGNUP=/d; /^OAUTH_MERGE_ACCOUNTS_BY_EMAIL=/d' "$ENV_FILE"
  cat >> "$ENV_FILE" <<ENV
# Entra ID (redirect URI in the app registration: https://$DOMAIN/oauth/microsoft/callback)
MICROSOFT_CLIENT_TENANT_ID=$LLM_ENTRA_TENANT_ID
MICROSOFT_CLIENT_ID=$LLM_ENTRA_CLIENT_ID
MICROSOFT_CLIENT_SECRET=$LLM_ENTRA_CLIENT_SECRET
MICROSOFT_REDIRECT_URI=https://$DOMAIN/oauth/microsoft/callback
ENABLE_OAUTH_SIGNUP=true
OAUTH_MERGE_ACCOUNTS_BY_EMAIL=true
ENV
  echo "    Entra ID sign-in configured"
fi
chmod 600 "$ENV_FILE"

cat > /etc/systemd/system/open-webui.service <<UNIT
# Written by deploy/llm/setup-ubuntu-llm.sh
[Unit]
Description=Open WebUI (127.0.0.1:$WEBUI_PORT)
After=docker.service ollama.service network-online.target
Requires=docker.service
Wants=network-online.target

[Service]
Restart=always
RestartSec=10
ExecStartPre=-/usr/bin/docker rm -f open-webui
ExecStart=/usr/bin/docker run --rm --name open-webui --network host \\
  --env-file $ENV_FILE -v open-webui:/app/backend/data \\
  --security-opt no-new-privileges \\
  ghcr.io/open-webui/open-webui:main
ExecStop=/usr/bin/docker stop open-webui

[Install]
WantedBy=multi-user.target
UNIT

# Weekly update: new Open WebUI image and new Ollama release, Sundays 04:00.
cat > /usr/local/sbin/llm-update <<'SH'
#!/usr/bin/env bash
# Written by deploy/llm/setup-ubuntu-llm.sh: update Open WebUI and Ollama.
set -euo pipefail
before="$(docker image inspect -f '{{.Id}}' ghcr.io/open-webui/open-webui:main 2>/dev/null || true)"
docker pull -q ghcr.io/open-webui/open-webui:main >/dev/null
after="$(docker image inspect -f '{{.Id}}' ghcr.io/open-webui/open-webui:main)"
[[ "$before" == "$after" ]] || { echo "Open WebUI updated"; systemctl restart open-webui; }
curl -fsSL https://ollama.com/install.sh -o /tmp/ollama-install.sh && sh /tmp/ollama-install.sh >/dev/null && rm -f /tmp/ollama-install.sh
systemctl restart ollama
docker image prune -f >/dev/null
echo "Ollama $(ollama --version 2>/dev/null | tail -1)"
SH
chmod 755 /usr/local/sbin/llm-update
cat > /etc/systemd/system/llm-update.service <<UNIT
[Unit]
Description=Update Open WebUI and Ollama (deploy/llm/setup-ubuntu-llm.sh)
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/llm-update
UNIT
cat > /etc/systemd/system/llm-update.timer <<UNIT
[Unit]
Description=Weekly Open WebUI and Ollama update
[Timer]
OnCalendar=Sun *-*-* 04:00:00
Persistent=true
[Install]
WantedBy=timers.target
UNIT

echo "    Pulling the Open WebUI image (a few minutes the first time)"
docker pull -q ghcr.io/open-webui/open-webui:main >/dev/null
systemctl daemon-reload
systemctl enable --now open-webui llm-update.timer >/dev/null
systemctl restart open-webui
echo -n "    Waiting for Open WebUI to start"
for _ in $(seq 1 90); do curl -fs "http://127.0.0.1:$WEBUI_PORT/health" >/dev/null && break; echo -n "."; sleep 2; done
echo
curl -fs "http://127.0.0.1:$WEBUI_PORT/health" >/dev/null && echo "    Open WebUI is up" \
  || echo "    !! Open WebUI not answering yet; check: journalctl -u open-webui -n 50" >&2

echo "==> 11/11 nginx + TLS for $DOMAIN"
mkdir -p /etc/nginx/snippets
# Locked until the admin account exists (see --open). A re-run never unlocks it on its own.
if [[ ! -f "$ACCESS_FILE" ]]; then
  cat > "$ACCESS_FILE" <<CONF
# Written by deploy/llm/setup-ubuntu-llm.sh: locked until 'setup-ubuntu-llm.sh ... --open'.
# Create the admin account first through an SSH tunnel: ssh -L $WEBUI_PORT:127.0.0.1:$WEBUI_PORT $DEPLOY_USER@$DOMAIN
deny all;
CONF
fi
SITE=/etc/nginx/sites-available/$DOMAIN
# Written once: certbot adds its TLS lines to this file, so a re-run must not put the plain version back.
if [[ -f "$SITE" ]]; then
  echo "    $SITE already there; leaving it (delete it to start from the template again)"
else
  cat > "$SITE" <<'CONF'
# Written by deploy/llm/setup-ubuntu-llm.sh. Certbot adds the "listen 443 ssl" lines the first time it runs.
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
limit_req_zone $binary_remote_addr zone=llm_login:10m rate=10r/m;

server {
    listen 80;
    listen [::]:80;
    server_name __DOMAIN__;

    server_tokens off;
    client_max_body_size 50m;          # document uploads for chat
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy same-origin always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header Permissions-Policy "camera=(), geolocation=(), payment=(), usb=()" always;

    # Let's Encrypt must reach this even while the site is locked.
    location /.well-known/acme-challenge/ { root /var/www/html; }

    # Slow brute force on the login and sign-up forms.
    location /api/v1/auths/ {
        include /etc/nginx/snippets/llm-access.conf;
        limit_req zone=llm_login burst=5 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:__PORT__;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        include /etc/nginx/snippets/llm-access.conf;
        proxy_pass http://127.0.0.1:__PORT__;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        # CPU-only models can take minutes to answer; stream instead of buffering.
        proxy_buffering off;
        proxy_read_timeout 15m;
        proxy_send_timeout 15m;
    }
}
CONF
  sed -i "s/__DOMAIN__/$DOMAIN/g; s/__PORT__/$WEBUI_PORT/g" "$SITE"
fi
ln -sf "$SITE" "/etc/nginx/sites-enabled/$DOMAIN"
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx >/dev/null
systemctl reload nginx || systemctl restart nginx

if [[ -n "$EMAIL" ]]; then
  MYIPS="$(ip -o addr show scope global | awk '{print $4}' | cut -d/ -f1)"
  RESOLVED="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | sort -u || true)"
  if certbot certificates 2>/dev/null | grep -q "Domains: $DOMAIN"; then
    echo "    Certificate for $DOMAIN already present."
  elif [[ -n "$RESOLVED" ]] && grep -qxF -f <(echo "$RESOLVED") <<<"$MYIPS"; then
    certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos -m "$EMAIL" --redirect
  else
    echo "    $DOMAIN resolves to '${RESOLVED:-nothing}', not this server ($(echo $MYIPS)); skipping the certificate."
    echo "    Point the DNS record here (DNS only, grey cloud, if Cloudflare), then run this script again."
  fi
  systemctl enable --now certbot.timer >/dev/null 2>&1 || true
else
  echo "    Certificate skipped: pass your email as the third argument once DNS for $DOMAIN points here."
fi

echo
echo "==> Checks"
aa-status --enabled 2>/dev/null && echo "    AppArmor: enabled" || echo "    !! AppArmor is not enabled" >&2
systemctl is-active --quiet fail2ban && echo "    fail2ban: active" || echo "    !! fail2ban is not running" >&2
echo "    Listening on all addresses (should be only 22, 80, 443):"
ss -tlnH | awk '{print $4}' | grep -vE '^(127\.|\[::1\])' | sed 's/^/      /' | sort -u
echo
if grep -q '^deny all;' "$ACCESS_FILE"; then
  echo "Done. The web UI is LOCKED until you create your admin account:"
  echo "  1. From your computer:  ssh -L $WEBUI_PORT:127.0.0.1:$WEBUI_PORT $DEPLOY_USER@$DOMAIN"
  echo "  2. Open http://localhost:$WEBUI_PORT and sign up. The first account becomes the admin."
  echo "  3. Back on the server:  sudo bash $0 $DEPLOY_USER $DOMAIN $EMAIL --open"
else
  echo "Done: https://$DOMAIN"
fi
