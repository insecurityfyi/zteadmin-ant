#!/usr/bin/env bash
# Security baseline for a VisCon1 VPS on AlmaLinux / RHEL / Rocky / CentOS Stream 9 or 10. Run as root:
#
#   sudo bash harden-el10.sh aperrego                  # SSH lockdown, automatic security updates, Cockpit off, sysctl, journald cap
#   sudo bash harden-el10.sh aperrego --auto-reboot    # also reboot on Sunday 04:30 when an update needs it
#   HARDEN_ALLOW_USERS="aperrego admin2" sudo -E bash harden-el10.sh aperrego   # more than one SSH login
#
# Safe to run again. These are the fixes from the security review (deploy/vps-audit.sh shows the result).
# The SSH part is skipped, with a message, while the deploy user has no key in ~/.ssh/authorized_keys,
# so this can't lock you out. Keep your current SSH session open and test a new one before closing it.
set -euo pipefail
trap 'echo "!! Stopped at line $LINENO: $BASH_COMMAND (safe to re-run after fixing)" >&2' ERR

DEPLOY_USER="${1:-aperrego}"
AUTO_REBOOT=0
for a in "${@:2}"; do
  case "$a" in
    --auto-reboot) AUTO_REBOOT=1 ;;
    *) echo "Unknown option: $a" >&2; exit 1 ;;
  esac
done
ALLOW_USERS="${HARDEN_ALLOW_USERS:-$DEPLOY_USER}"

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
id "$DEPLOY_USER" >/dev/null 2>&1 || { echo "User $DEPLOY_USER does not exist." >&2; exit 1; }
HOME_DIR="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"

echo "==> 1/7 SSH: keys only, no root login, only $ALLOW_USERS"
KEYS="$HOME_DIR/.ssh/authorized_keys"
if [[ -s "$KEYS" ]] && grep -qE '^(ssh-|ecdsa-|sk-)' "$KEYS"; then
  chmod 700 "$HOME_DIR/.ssh"; chmod 600 "$KEYS"; chown -R "$DEPLOY_USER": "$HOME_DIR/.ssh"
  restorecon -R "$HOME_DIR/.ssh" 2>/dev/null || true
  # sshd keeps the first value it reads and reads drop-ins in name order, so 10- wins over the
  # 50-redhat.conf / 50-cloud-init.conf files that some images use to turn passwords back on.
  cat > /etc/ssh/sshd_config.d/10-viscon1-hardening.conf <<CONF
# Written by deploy/harden-el10.sh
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
  chmod 600 /etc/ssh/sshd_config.d/10-viscon1-hardening.conf
  sshd -t
  systemctl reload sshd
  echo "    Done. Before closing this session, check a NEW one works: ssh $DEPLOY_USER@<this server>"
  passwd -S "$DEPLOY_USER" 2>/dev/null | grep -qE ' (P|PS) ' \
    || echo "    Note: $DEPLOY_USER has no password, so sudo will not work. Set one: passwd $DEPLOY_USER"
else
  echo "    SKIPPED: $KEYS has no SSH key yet. Add yours (ssh-copy-id $DEPLOY_USER@<server>), then run this again."
fi

echo "==> 2/7 Cockpit web console off (port 9090)"
systemctl disable --now cockpit.socket cockpit.service >/dev/null 2>&1 || true
if systemctl is-active --quiet firewalld; then
  ZONE="$(firewall-cmd --get-default-zone)"
  firewall-cmd --permanent --zone="$ZONE" --remove-service=cockpit >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null
fi

echo "==> 3/7 Automatic security updates (dnf-automatic)"
dnf -y install dnf-automatic >/dev/null
dnf -y install dnf-utils >/dev/null 2>&1 || dnf -y install yum-utils >/dev/null 2>&1 || true   # needs-restarting
if [[ -d /etc/dnf/dnf5-plugins ]] || dnf --version 2>/dev/null | grep -qi dnf5; then
  mkdir -p /etc/dnf/dnf5-plugins
  cat > /etc/dnf/dnf5-plugins/automatic.conf <<CONF
# Written by deploy/harden-el10.sh
[commands]
upgrade_type = security
apply_updates = yes
[emitters]
emit_via = stdio
CONF
else
  CONF=/etc/dnf/automatic.conf
  sed -i -E 's/^upgrade_type *=.*/upgrade_type = security/; s/^apply_updates *=.*/apply_updates = yes/' "$CONF"
  grep -q '^upgrade_type = security' "$CONF" || echo "    !! could not set upgrade_type in $CONF; check it by hand" >&2
fi
systemctl enable --now dnf-automatic.timer
systemctl list-timers dnf-automatic.timer --no-pager | sed -n '2p' | sed 's/^/    next run: /'

echo "==> 4/7 Reboot when an update needs it"
if [[ "$AUTO_REBOOT" == "1" ]]; then
  cat > /etc/systemd/system/viscon1-reboot-if-needed.service <<UNIT
[Unit]
Description=Reboot if an installed update needs it (deploy/harden-el10.sh)
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'needs-restarting -r >/dev/null || systemctl reboot'
UNIT
  cat > /etc/systemd/system/viscon1-reboot-if-needed.timer <<UNIT
[Unit]
Description=Weekly check for a needed reboot
[Timer]
OnCalendar=Sun *-*-* 04:30:00
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now viscon1-reboot-if-needed.timer
  echo "    On: Sundays 04:30 server time. VisCon1 starts again on its own (linger + Quadlet)."
else
  echo "    Off (add --auto-reboot to turn it on). Check by hand with: needs-restarting -r"
fi

echo "==> 5/7 Kernel network settings"
cat > /etc/sysctl.d/90-viscon1-hardening.conf <<CONF
# Written by deploy/harden-el10.sh. ip_forward is left alone (Podman manages it).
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
CONF
sysctl -q --system

echo "==> 6/7 Journal size cap (1 GB) and time sync"
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=1G\n' > /etc/systemd/journald.conf.d/10-viscon1.conf
systemctl restart systemd-journald
dnf -y install chrony >/dev/null 2>&1 || true
systemctl enable --now chronyd >/dev/null 2>&1 || true

echo "==> 7/7 Checks"
[[ "$(getenforce 2>/dev/null)" == "Enforcing" ]] && echo "    SELinux: Enforcing" \
  || echo "    !! SELinux is $(getenforce 2>/dev/null || echo unknown). Set SELINUX=enforcing in /etc/selinux/config and reboot." >&2
systemctl is-active --quiet fail2ban && echo "    fail2ban: active" || echo "    fail2ban: not running (bootstrap-centos9.sh installs it)"
echo "    Listening on all addresses (should be only 22, 80, 443):"
ss -tlnH | awk '{print $4}' | grep -vE '^(127\.|\[::1\])' | sed 's/^/      /' | sort -u
echo
echo "Done. Run 'sudo bash deploy/vps-audit.sh' to see the full picture."
