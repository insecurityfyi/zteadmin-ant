#!/usr/bin/env bash
# Build the NEW VisCon1 server (AlmaLinux 10, or any EL9/10) before moving data onto it. Run as root:
#
#   dnf -y install git
#   git clone https://github.com/insecurityfyi/zteadmin-ant /root/zteadmin-ant
#   bash /root/zteadmin-ant/deploy/migrate/bootstrap-new.sh aperrego vc1.perrego.net you@example.com
#
# What it does (safe to run again):
#   1. creates the deploy user (wheel group) if missing and copies root's SSH keys to it if it has none
#   2. clones the repo to ~deploy-user/zteadmin-ant (the path update.sh and its timer expect)
#   3. runs deploy/bootstrap-centos9.sh with LW_SKIP_SECRETS=1: packages, firewalld (22/80/443 only),
#      fail2ban, nginx, SELinux boolean, linger. No new secrets: restore.sh brings the old server's.
#      It also gets the Let's Encrypt certificate for the new name, once its DNS record points here.
#   4. runs deploy/harden-el10.sh: SSH keys only, no root login, dnf-automatic, Cockpit off, sysctl
#
# Step-by-step context: docs/migrate-vps.md.
set -euo pipefail
trap 'echo "!! Stopped at line $LINENO: $BASH_COMMAND (safe to re-run after fixing)" >&2' ERR

DEPLOY_USER="${1:-aperrego}"
DOMAIN="${2:-vc1.perrego.net}"
EMAIL="${3:-}"
REPO_URL="${LW_REPO_URL:-https://github.com/insecurityfyi/zteadmin-ant.git}"
REPO_BRANCH="${LW_REPO_BRANCH:-main}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"      # .../deploy

[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
. /etc/os-release
echo "==> Building $DOMAIN on $PRETTY_NAME"

echo "==> 1/4 Deploy user $DEPLOY_USER"
if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
  useradd -m -G wheel "$DEPLOY_USER"
  echo "    Created $DEPLOY_USER. Give it a password for sudo now:  passwd $DEPLOY_USER"
fi
HOME_DIR="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
if [[ ! -s "$HOME_DIR/.ssh/authorized_keys" && -s /root/.ssh/authorized_keys ]]; then
  install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$HOME_DIR/.ssh"
  install -m 600 -o "$DEPLOY_USER" -g "$DEPLOY_USER" /root/.ssh/authorized_keys "$HOME_DIR/.ssh/authorized_keys"
  restorecon -R "$HOME_DIR/.ssh" 2>/dev/null || true
  echo "    Copied root's SSH keys to $DEPLOY_USER (restore.sh adds the old server's keys too)"
fi
grep -q "^$DEPLOY_USER:" /etc/subuid || usermod --add-subuids 100000-165535 --add-subgids 100000-165535 "$DEPLOY_USER"

echo "==> 2/4 Repository in $HOME_DIR/zteadmin-ant"
dnf -y install git >/dev/null
if [[ ! -d "$HOME_DIR/zteadmin-ant/.git" ]]; then
  sudo -u "$DEPLOY_USER" git clone --quiet -b "$REPO_BRANCH" "$REPO_URL" "$HOME_DIR/zteadmin-ant"
fi
sudo -u "$DEPLOY_USER" git -C "$HOME_DIR/zteadmin-ant" log -1 --format='    at %h %s'

echo "==> 3/4 Base install (bootstrap-centos9.sh)"
CERT_EMAIL=""
if [[ -n "$EMAIL" ]]; then
  MYIPS="$(ip -o addr show scope global | awk '{print $4}' | cut -d/ -f1)"
  RESOLVED="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | sort -u)"
  if grep -qxF -f <(echo "$RESOLVED") <<<"$MYIPS" 2>/dev/null; then
    CERT_EMAIL="$EMAIL"
  else
    echo "    $DOMAIN resolves to '${RESOLVED:-nothing}', not this server ($(echo $MYIPS)); skipping the certificate."
    echo "    Point the DNS record here (DNS only, grey cloud, if Cloudflare), then run this script again."
  fi
fi
LW_SKIP_SECRETS=1 bash "$HERE/bootstrap-centos9.sh" "$DEPLOY_USER" "$DOMAIN" "$CERT_EMAIL"

echo "==> 4/4 Hardening (harden-el10.sh)"
bash "$HERE/harden-el10.sh" "$DEPLOY_USER"

echo
echo "New server is ready for data. Next (docs/migrate-vps.md): run export.sh on the old server, copy the"
echo "file here, then: sudo bash $HOME_DIR/zteadmin-ant/deploy/migrate/restore.sh <file>.tar"
