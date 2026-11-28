#!/usr/bin/env bash
# On the OLD server, after the final export: send everything that still arrives here to the new server, so
# pollers, NSS feeds and browsers that still resolve the old address keep working while DNS catches up.
# Run as root:
#
#   sudo bash forward-old.sh 129.121.160.238      # forward to the new server (checks it answers first)
#   sudo bash forward-old.sh --undo               # put the original nginx file back (rollback)
#   sudo bash forward-old.sh --status             # what is it doing now, and how much traffic still comes here
#
# Options: --domain utilz.perrego.net (the name this server answers to)
#
# It rewrites each "proxy_pass http://127.0.0.1:8080;" in /etc/nginx/conf.d/<domain>.conf to the new server
# over HTTPS (certificate checked against <domain>, which the new server also holds), after saving the
# original as /root/<domain>.conf.pre-forward. The new server then sees this server's address as the
# client's for forwarded requests; that's expected until DNS has moved.
# When nothing comes here any more (--status), stop nginx: pollers still connected through here reconnect
# and find the new address.
set -euo pipefail
trap 'echo "!! forward-old.sh stopped at line $LINENO: $BASH_COMMAND" >&2' ERR

DOMAIN=utilz.perrego.net
NEW_IP=""
MODE=forward
while [[ $# -gt 0 ]]; do
  case "$1" in
    --undo) MODE=undo ;;
    --status) MODE=status ;;
    --domain) DOMAIN="$2"; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *) NEW_IP="$1" ;;
  esac
  shift
done
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
CONF="/etc/nginx/conf.d/$DOMAIN.conf"
SAVED="/root/$DOMAIN.conf.pre-forward"
[[ -f "$CONF" ]] || { echo "!! $CONF not found (use --domain)." >&2; exit 1; }

case "$MODE" in
  status)
    if grep -q 'proxy_ssl_name' "$CONF"; then
      echo "Forwarding to: $(grep -m1 -oE 'proxy_pass https://[^;]+' "$CONF" | cut -d/ -f3)"
    else
      echo "Not forwarding (serving locally)."
    fi
    LOG=/var/log/nginx/access.log
    if [[ -f "$LOG" ]]; then
      since="$(date -d '-15 min' '+%d/%b/%Y:%H:%M')"
      echo "Requests in the last 15 minutes: $(awk -v s="$since" 'substr($4,2,17) >= s' "$LOG" | wc -l)"
      echo "Busiest client addresses (last 1000 requests):"
      tail -n 1000 "$LOG" | awk '{print $1}' | sort | uniq -c | sort -rn | head -10
    fi
    echo "Open connections to 443 now: $(ss -Htn state established '( sport = :443 )' | wc -l)"
    exit 0 ;;
  undo)
    [[ -f "$SAVED" ]] || { echo "!! No saved copy at $SAVED; nothing to undo." >&2; exit 1; }
    cp -a "$SAVED" "$CONF"
    nginx -t
    systemctl reload nginx
    echo "Put the original $CONF back; nginx serves the local app again."
    echo "Start it if it's stopped (as the deploy user): systemctl --user start linkwatch-web linkwatch-update.timer"
    exit 0 ;;
esac

[[ "$NEW_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Give the new server's IPv4 address: forward-old.sh 1.2.3.4" >&2; exit 1; }
echo "==> Checking https://$DOMAIN/healthz on $NEW_IP"
curl -fsS --max-time 10 --resolve "$DOMAIN:443:$NEW_IP" "https://$DOMAIN/healthz" >/dev/null \
  || { echo "!! The new server didn't answer for $DOMAIN with a valid certificate. Not forwarding." >&2; exit 1; }
echo "    OK"

if grep -q 'proxy_ssl_name' "$CONF"; then
  echo "Already forwarding; re-applying to $NEW_IP"
  cp -a "$SAVED" "$CONF"
fi
[[ -f "$SAVED" ]] || cp -a "$CONF" "$SAVED"
sed -i -E "s#^([[:space:]]*)proxy_pass http://127\.0\.0\.1:8080;#\1proxy_pass https://$NEW_IP;\n\1proxy_ssl_server_name on;\n\1proxy_ssl_name $DOMAIN;\n\1proxy_ssl_verify on;\n\1proxy_ssl_verify_depth 3;\n\1proxy_ssl_trusted_certificate /etc/pki/tls/certs/ca-bundle.crt;#" "$CONF"
n="$(grep -c "proxy_pass https://$NEW_IP;" "$CONF" || true)"
[[ "$n" -gt 0 ]] || { cp -a "$SAVED" "$CONF"; echo "!! Found no 'proxy_pass http://127.0.0.1:8080;' lines to change." >&2; exit 1; }
if ! nginx -t 2>/dev/null; then
  nginx -t || true
  cp -a "$SAVED" "$CONF"
  echo "!! nginx rejected the change; put the original back." >&2; exit 1
fi
systemctl reload nginx
sleep 1
curl -fsS --max-time 10 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/healthz" >/dev/null \
  && echo "==> Forwarding $n locations to $NEW_IP; https://$DOMAIN/healthz through this server answers." \
  || echo "!! Forwarding is on but /healthz through this server failed. Check: tail /var/log/nginx/error.log; undo: $0 --undo" >&2
