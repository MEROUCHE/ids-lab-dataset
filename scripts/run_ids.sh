#!/usr/bin/env bash
# One-command IDS launcher: capture + live scoring + dashboard.
#
# Starts, in the background:
#   1. tcpdump, rotating captures into WATCH_DIR
#   2. watch_and_score.py, extracting/scoring each finished capture
#   3. dashboard.py, serving a live view of alerts + traffic volume
#
# Ctrl+C stops all three cleanly.
#
# Usage (defaults shown match the lab setup used throughout this project):
#   ./run_ids.sh
#   ./run_ids.sh -i enp0s3 -x 192.168.56.1 -d ~/ids_watch -p 8090
#
# Run this from the directory containing watch_and_score.py and dashboard.py
# (or edit SCRIPT_DIR below), inside the Python environment that has
# nfstream, pandas, joblib, scikit-learn and flask installed (e.g. demoenv).

set -euo pipefail

# ---- defaults, override with flags -----------------------------------
IFACE="enp0s3"                      # capture interface
EXCLUDE_HOST="192.168.56.1"         # don't capture this host's traffic (e.g. your own management SSH)
WATCH_DIR="$HOME/ids_watch"         # where rotating pcaps + logs live
MODEL="$HOME/models/rf_lab_final.joblib"
FEATURES="$HOME/models/lab_feature_cols.json"
ROTATE_SECONDS=30
DASHBOARD_PORT=8090
CAPTURE_USER="$(whoami)"            # tcpdump -Z target, so files aren't root-owned
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
Usage: $0 [-i iface] [-x exclude_host] [-d watch_dir] [-m model.joblib] [-f features.json] [-g rotate_secs] [-p port]
  -i  capture interface (default: $IFACE)
  -x  host to exclude from capture, e.g. your own SSH client (default: $EXCLUDE_HOST)
  -d  watch directory for pcaps/alerts/logs (default: $WATCH_DIR)
  -m  path to the trained model .joblib (default: $MODEL)
  -f  path to the feature list .json (default: $FEATURES)
  -g  tcpdump rotation interval in seconds (default: $ROTATE_SECONDS)
  -p  dashboard port (default: $DASHBOARD_PORT)
EOF
  exit 1
}

while getopts "i:x:d:m:f:g:p:h" opt; do
  case "$opt" in
    i) IFACE="$OPTARG" ;;
    x) EXCLUDE_HOST="$OPTARG" ;;
    d) WATCH_DIR="$OPTARG" ;;
    m) MODEL="$OPTARG" ;;
    f) FEATURES="$OPTARG" ;;
    g) ROTATE_SECONDS="$OPTARG" ;;
    p) DASHBOARD_PORT="$OPTARG" ;;
    h|*) usage ;;
  esac
done

mkdir -p "$WATCH_DIR"
ALERTS_CSV="$WATCH_DIR/alerts.csv"
WINDOW_LOG_CSV="$WATCH_DIR/alerts_windows.csv"

for f in "$MODEL" "$FEATURES"; do
  if [[ ! -f "$f" ]]; then
    echo "error: required file not found: $f" >&2
    exit 1
  fi
done

# Authenticate sudo clearly, up front, BEFORE anything is backgrounded --
# a sudo prompt inside a backgrounded process has no clean way to reach
# the user and will just time out (this is what was happening before).
echo "this script needs sudo for tcpdump; you may be asked for your password now:"
sudo -v

# Keep the sudo timestamp refreshed in the background for the whole run,
# so a long demo doesn't suddenly lose tcpdump partway through.
( while true; do sudo -n true; sleep 60; done ) &
SUDO_KEEPALIVE_PID=$!

PIDS=()
cleanup() {
  echo
  echo "stopping..."
  kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      sudo kill "$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  echo "stopped."
}
trap cleanup EXIT INT TERM

echo "== IDS launcher =="
echo "interface:        $IFACE"
echo "excluding host:    $EXCLUDE_HOST"
echo "watch dir:         $WATCH_DIR"
echo "rotation:          every ${ROTATE_SECONDS}s"
echo "model:             $MODEL"
echo "dashboard:         http://<this-machine-ip>:${DASHBOARD_PORT}"
echo

echo "[1/3] starting capture..."
# "not host EXCLUDE_HOST" keeps out your own management traffic (e.g. the SSH
# session you're running this from). "and not ip6" keeps out IPv6 control
# traffic (DHCPv6-adjacent neighbor discovery, router solicitation, etc.):
# the model was trained entirely on IPv4 TCP/UDP application traffic, so any
# IPv6 or other non-IPv4 flow is guaranteed to be something it has never
# seen and will be scored unreliably (see the project README's findings on
# the DHCP and ICMPv6 false positives for why this scope was chosen).
sudo tcpdump -i "$IFACE" -G "$ROTATE_SECONDS" -U -Z "$CAPTURE_USER" \
  "not host $EXCLUDE_HOST and not ip6" \
  -w "$WATCH_DIR/capture-%Y%m%d-%H%M%S.pcap" \
  > "$WATCH_DIR/tcpdump.log" 2>&1 &
PIDS+=($!)
sleep 1

echo "[2/3] starting watcher/scorer..."
python "$SCRIPT_DIR/watch_and_score.py" \
  --watch-dir "$WATCH_DIR" \
  --model "$MODEL" \
  --features "$FEATURES" \
  --alerts "$ALERTS_CSV" \
  --window-log "$WINDOW_LOG_CSV" \
  > "$WATCH_DIR/watcher.log" 2>&1 &
PIDS+=($!)
sleep 1

echo "[3/3] starting dashboard..."
python "$SCRIPT_DIR/dashboard.py" \
  --alerts "$ALERTS_CSV" \
  --window-log "$WINDOW_LOG_CSV" \
  --port "$DASHBOARD_PORT" \
  > "$WATCH_DIR/dashboard.log" 2>&1 &
PIDS+=($!)

echo
echo "all three running (pids: ${PIDS[*]})"
echo "logs: $WATCH_DIR/{tcpdump,watcher,dashboard}.log"
echo "open the dashboard in a browser, then Ctrl+C here to stop everything."
echo

wait
