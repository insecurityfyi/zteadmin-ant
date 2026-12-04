#!/usr/bin/env bash
# Run a model on this server for the VisCon1 assistant (Ollama in its own capped container). Run as the deploy
# user (aperrego), not root:
#
#   ~/zteadmin-ant/deploy/enable-local-llm.sh                     # qwen3.5:4b, capped at 6 GB of RAM and 6 CPUs
#   ~/zteadmin-ant/deploy/enable-local-llm.sh qwen3.5:9b --mem 9g # a bigger, slower model
#   ~/zteadmin-ant/deploy/enable-local-llm.sh qwen3.5:4b --mem 6g --cpus 4
#   ~/zteadmin-ant/deploy/enable-local-llm.sh status
#   ~/zteadmin-ant/deploy/enable-local-llm.sh off [--purge]       # stop it (--purge also deletes the model files)
#
# Then in VisCon1: Settings > AI assistant > Endpoint URL  http://linkwatch-ollama:11434/v1, no API key,
# and the model name. Nothing listens on the host or the internet: only the web app's container can reach it.
# Run it again any time to change the model or the caps, or to update Ollama (OLLAMA_TAG=0.x.y to pin one).
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QUADLET_DIR="$HOME/.config/containers/systemd"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
TAG="${OLLAMA_TAG:-latest}"
MODEL="qwen3.5:4b"; MEM="6g"; CPUS="6"; ACTION="on"; PURGE=0

if [ "$(id -u)" -eq 0 ]; then echo "Run this as the deploy user (e.g. aperrego), not root or sudo." >&2; exit 1; fi
while [ $# -gt 0 ]; do
  case "$1" in
    off|status) ACTION="$1" ;;
    --purge) PURGE=1 ;;
    --mem) MEM="${2:?--mem needs a size like 9g}"; shift ;;
    --cpus) CPUS="${2:?--cpus needs a number}"; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    -*) echo "Unknown option $1" >&2; exit 1 ;;
    *) MODEL="$1" ;;
  esac
  shift
done

if [ "$ACTION" = "status" ]; then
  systemctl --user --no-pager status linkwatch-ollama.service | sed -n '1,5p' || true
  podman exec linkwatch-ollama ollama list 2>/dev/null || echo "linkwatch-ollama isn't running."
  podman exec linkwatch-ollama ollama ps 2>/dev/null || true
  podman stats --no-stream linkwatch-ollama 2>/dev/null || true
  exit 0
fi

if [ "$ACTION" = "off" ]; then
  systemctl --user stop linkwatch-ollama.service 2>/dev/null || true
  rm -f "$QUADLET_DIR/linkwatch-ollama.container"
  if [ "$PURGE" = 1 ]; then
    rm -f "$QUADLET_DIR/linkwatch-ollama.volume"
    systemctl --user daemon-reload
    podman volume rm -f linkwatch-ollama >/dev/null 2>&1 || true
    echo "Local model stopped and its files deleted."
  else
    systemctl --user daemon-reload
    echo "Local model stopped. Its files are kept (add --purge to delete them)."
  fi
  echo "Point Settings > AI assistant at another endpoint, or turn the assistant off."
  exit 0
fi

case "$MODEL" in
  *cloud*) echo "$MODEL is an Ollama cloud model: it runs on ollama.com, not here. Pick a local one." >&2; exit 1 ;;
esac
[[ "$MEM" =~ ^[0-9]+[gGmM]$ ]] || { echo "--mem must look like 9g" >&2; exit 1; }
[[ "$CPUS" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "--cpus must be a number" >&2; exit 1; }

# keep room for VisCon1: at least 4 GB of the machine's memory stays outside the cap
total_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
cap_mb=${MEM%[gGmM]}
if [[ "$MEM" =~ [gG]$ ]]; then cap_mb=$(( cap_mb * 1024 )); fi
if [ $(( total_mb - cap_mb )) -lt 4096 ]; then
  echo "!! A $MEM cap leaves less than 4 GB of this server's $(( total_mb / 1024 )) GB for VisCon1. Use a smaller --mem or model." >&2
  exit 1
fi

echo "==> Installing linkwatch-ollama (Ollama $TAG, cap $MEM RAM, $CPUS CPUs)"
mkdir -p "$QUADLET_DIR"
cp "$REPO/deploy/quadlet/linkwatch.network" "$QUADLET_DIR/" 2>/dev/null || true
cp "$REPO/deploy/llm/linkwatch-ollama.volume" "$QUADLET_DIR/"
sed -e "s/@MEM@/$MEM/g" -e "s/@CPUS@/$CPUS/g" -e "s/@TAG@/$TAG/g" \
  "$REPO/deploy/llm/linkwatch-ollama.container" > "$QUADLET_DIR/linkwatch-ollama.container"
podman pull "docker.io/ollama/ollama:$TAG"
systemctl --user daemon-reload
systemctl --user restart linkwatch-ollama.service

for _ in $(seq 1 60); do
  podman exec linkwatch-ollama ollama list >/dev/null 2>&1 && break
  sleep 2
done
podman exec linkwatch-ollama ollama --version

echo "==> Downloading $MODEL (several GB the first time)"
podman exec linkwatch-ollama ollama pull "$MODEL"

echo "==> Test answer from $MODEL (the first one loads the model, which takes a little while)"
timeout 600 podman exec linkwatch-ollama ollama run "$MODEL" "Reply with the single word: ready" </dev/null | tail -3 || \
  echo "!! The test answer didn't finish; check: journalctl --user -u linkwatch-ollama -n 50" >&2

if podman exec linkwatch-web python -c "import urllib.request; urllib.request.urlopen('http://linkwatch-ollama:11434/v1/models', timeout=5)" 2>/dev/null; then
  echo "==> The VisCon1 web app can reach it."
else
  echo "!! The web app couldn't reach http://linkwatch-ollama:11434 yet. If linkwatch-web is running, restart it once:"
  echo "   systemctl --user restart linkwatch-web"
fi
cat <<MSG

Done. In VisCon1, Settings > AI assistant:
  Endpoint URL   http://linkwatch-ollama:11434/v1
  API key        (leave empty)
  Model          $MODEL
Press Test connection, tick Turn the assistant on, and Save.

Check on it with:  ~/zteadmin-ant/deploy/enable-local-llm.sh status
MSG
