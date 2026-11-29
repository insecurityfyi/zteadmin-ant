#!/usr/bin/env bash
# Check the NEW VisCon1 server: hardening, services, app, TLS for both names, DNS and pollers. Changes nothing
# (except --renew-test, which runs certbot's dry run). Run as root:
#
#   sudo bash verify.sh                       # before or after the DNS change
#   sudo bash verify.sh --renew-test          # also `certbot renew --dry-run` (needs both names' DNS pointing here)
#
# Options: --domain vc1.perrego.net  --old-domain utilz.perrego.net  --user aperrego
# Exit code: 0 when nothing FAILed (WARN lines are worth reading but don't block the cutover).
set -uo pipefail

DOMAIN=vc1.perrego.net
OLD_DOMAIN=utilz.perrego.net
U=aperrego
RENEW=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift ;;
    --old-domain) OLD_DOMAIN="$2"; shift ;;
    --user) U="$2"; shift ;;
    --renew-test) RENEW=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
cd /
UIDN="$(id -u "$U")"
HOME_DIR="$(getent passwd "$U" | cut -d: -f6)"
asu() { sudo -u "$U" -H env XDG_RUNTIME_DIR="/run/user/$UIDN" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UIDN/bus" "$@"; }
psql_q() { asu podman exec linkwatch-db psql -U linkwatch -d linkwatch -XAtF ' | ' -c "$1" 2>/dev/null; }

FAILS=0; WARNS=0
ok()   { printf '  PASS  %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; WARNS=$((WARNS+1)); }
bad()  { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS+1)); }
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }
sec()  { printf '\n%s\n' "$*"; }

sec "System"
. /etc/os-release; echo "  $PRETTY_NAME, kernel $(uname -r)"
[[ "$ID" == almalinux ]] && ok "AlmaLinux" || warn "OS is $ID, not AlmaLinux"
[[ "$(getenforce)" == Enforcing ]] && ok "SELinux enforcing" || bad "SELinux is $(getenforce)"
[[ "$(getsebool httpd_can_network_connect | awk '{print $NF}')" == on ]] && ok "SELinux lets nginx reach the app" || bad "setsebool -P httpd_can_network_connect 1"
needs-restarting -r >/dev/null 2>&1 && ok "no reboot pending" || warn "a reboot is pending (needs-restarting -r)"

sec "Hardening"
check "firewalld running" systemctl is-active firewalld
svcs="$(firewall-cmd --list-services 2>/dev/null)"; ports="$(firewall-cmd --list-ports 2>/dev/null)"
extra="$(tr ' ' '\n' <<<"$svcs" | grep -vxE 'ssh|http|https|' | xargs)"
[[ -z "$extra" && -z "$ports" ]] && ok "firewall allows only ssh, http, https" || warn "firewall also allows: $extra $ports"
systemctl is-active --quiet cockpit.socket && bad "Cockpit is listening (harden-el10.sh turns it off)" || ok "Cockpit off"
public="$(ss -tlnH | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | sed -E 's/.*:([0-9]+)$/\1/' | sort -un | xargs)"
[[ "$public" == "22 80 443" ]] && ok "listening publicly on: $public" || warn "listening publicly on: $public (expected 22 80 443)"
ss -tlnH | awk '{print $4}' | grep -qE '^127\.0\.0\.1:8080$' && ok "app port 8080 on 127.0.0.1 only" || bad "app isn't on 127.0.0.1:8080 (or is on a public address)"
sshd="$(sshd -T 2>/dev/null)"
grep -qx 'permitrootlogin no' <<<"$sshd" && ok "SSH: no root login" || bad "SSH: root login allowed (harden-el10.sh)"
grep -qx 'passwordauthentication no' <<<"$sshd" && ok "SSH: keys only" || bad "SSH: passwords allowed (harden-el10.sh)"
grep -qE "^allowusers .*\b$U\b" <<<"$sshd" && ok "SSH: AllowUsers includes $U" || warn "SSH: no AllowUsers line"
check "fail2ban running" systemctl is-active fail2ban
check "automatic security updates (dnf-automatic.timer)" systemctl is-enabled dnf-automatic.timer
check "certificate renewal timer" systemctl is-enabled certbot-renew.timer

sec "VisCon1 services ($U)"
loginctl show-user "$U" -p Linger 2>/dev/null | grep -q yes && ok "linger on (services run without a login)" || bad "sudo loginctl enable-linger $U"
for unit in linkwatch-db linkwatch-web linkwatch-guacd; do
  asu systemctl --user is-active --quiet "$unit" && ok "$unit running" || bad "$unit not running"
done
asu systemctl --user is-enabled --quiet linkwatch-update.timer && ok "auto-update timer on" || warn "auto-update timer off (enable-auto-update.sh)"
asu systemctl --user is-enabled --quiet linkwatch-backup.timer || crontab -l -u "$U" 2>/dev/null | grep -q pg_dump \
  && ok "nightly database backup" || warn "no nightly database backup"
perm="$(stat -c %a "$HOME_DIR/.config/linkwatch/linkwatch.env" 2>/dev/null)"
[[ "$perm" == 600 ]] && ok "secrets file is 600" || bad "linkwatch.env permissions are ${perm:-missing}"
grep -q "^LW_PUBLIC_URL=https://$DOMAIN$" "$HOME_DIR/.config/linkwatch/linkwatch.env" && ok "LW_PUBLIC_URL is https://$DOMAIN" || bad "LW_PUBLIC_URL isn't https://$DOMAIN"
curl -fsS --max-time 5 http://127.0.0.1:8080/healthz >/dev/null && ok "app healthy on 127.0.0.1:8080" || bad "app /healthz failed"
asu podman exec linkwatch-web python -c "import socket; socket.create_connection(('linkwatch-guacd', 4822), 3)" >/dev/null 2>&1 \
  && ok "remote desktop: the app reaches guacd" || warn "remote desktop: the app can't reach linkwatch-guacd:4822 (RDP consoles won't open; docs/rdp.md)"
echo "  running commit: $(cat "$HOME_DIR/linkwatch/deployed-commit" 2>/dev/null | cut -c1-12)"

sec "HTTPS"
for name in "$DOMAIN" "$OLD_DOMAIN"; do
  hdrs="$(curl -sS -D - -o /dev/null --max-time 10 --resolve "$name:443:127.0.0.1" "https://$name/healthz" 2>&1)"
  if grep -qE '^HTTP/[0-9.]+ 200' <<<"$hdrs"; then ok "https://$name/healthz answers here with a valid certificate"; else bad "https://$name/healthz here: $(head -1 <<<"$hdrs")"; fi
  pem="$(echo | openssl s_client -connect 127.0.0.1:443 -servername "$name" 2>/dev/null | openssl x509 2>/dev/null)"
  end="$(openssl x509 -noout -enddate <<<"$pem" 2>/dev/null | cut -d= -f2)"
  if [[ -n "$end" ]] && ! openssl x509 -noout -checkhost "$name" <<<"$pem" 2>/dev/null | grep -q 'does match'; then
    bad "$name: this server has no certificate for it yet (restore.sh copies the old one)"
  elif [[ -n "$end" ]]; then
    days=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
    (( days > 20 )) && ok "$name certificate: $days days left" || warn "$name certificate: $days days left (renews only while its DNS points here)"
  fi
done
grep -qi '^x-frame-options: DENY' <<<"$(curl -sS -D - -o /dev/null --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/healthz" 2>/dev/null)" \
  && ok "security headers present" || warn "security headers missing on $DOMAIN"
loc="$(curl -sS -o /dev/null -w '%{redirect_url}' --resolve "$OLD_DOMAIN:443:127.0.0.1" "https://$OLD_DOMAIN/devices" 2>/dev/null)"
[[ "$loc" == "https://$DOMAIN/devices" ]] && ok "browsers on $OLD_DOMAIN are sent to $DOMAIN" || warn "$OLD_DOMAIN/devices redirect: ${loc:-none}"

sec "DNS (as this server sees it)"
myips="$(ip -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | xargs)"
for name in "$DOMAIN" "$OLD_DOMAIN"; do
  r="$(getent ahostsv4 "$name" | awk '{print $1}' | sort -u | xargs)"
  if [[ -z "$r" ]]; then bad "$name doesn't resolve"
  elif [[ " $myips " == *" $r "* ]]; then ok "$name -> $r (this server)"
  else warn "$name -> $r (this server is $myips; Cloudflare proxied names show Cloudflare's addresses, which is fine)"; fi
done
# getent also lists IPv4 addresses in ::ffff:a.b.c.d form; only a real AAAA record counts
getent ahostsv6 "$OLD_DOMAIN" | awk '{print $1}' | grep -v '^::ffff:' | grep -q ':' && warn "$OLD_DOMAIN has an IPv6 (AAAA) record: move or delete it too"

sec "Pollers and feeds (database)"
rows="$(psql_q "select name, coalesce(to_char(last_seen,'YYYY-MM-DD HH24:MI'),'never'), coalesce(last_ip,''),
                case when last_seen > now() at time zone 'utc' - interval '10 minutes' then 'connected' else 'not seen recently' end
         from pollers where not revoked order by name")"
if [[ -n "$rows" ]]; then
  sed 's/^/    /' <<<"$rows"
  n_off="$(grep -c 'not seen recently' <<<"$rows")"
  [[ "$n_off" == 0 ]] && ok "every poller checked in within 10 minutes" || warn "$n_off poller(s) not seen in 10 minutes (normal until DNS has moved)"
else
  warn "no pollers listed (or the database isn't reachable)"
fi
old_hits="$(tail -n 2000 "/var/log/nginx/$OLD_DOMAIN-alias.access.log" 2>/dev/null | wc -l)"
echo "  requests to the old name lately: $old_hits (see /var/log/nginx/$OLD_DOMAIN-alias.access.log)"

if [[ "$RENEW" == 1 ]]; then
  sec "Certificate renewal (dry run)"
  certbot renew --dry-run 2>&1 | grep -E 'success|fail|Congratulations|simulat' | sed 's/^/    /'
  certbot renew --dry-run >/dev/null 2>&1 && ok "both certificates can renew" || bad "certbot renew --dry-run failed"
fi

printf '\n%s FAIL, %s WARN\n' "$FAILS" "$WARNS"
[[ "$FAILS" == 0 ]]
