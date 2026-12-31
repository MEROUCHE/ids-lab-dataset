"""Live IDS dashboard: a small local web page showing recent alerts and
traffic-volume history, read from the CSVs written by watch_and_score.py.

This is a plain local web app, not a hosted page: it reads files from this
machine's disk, so it must be run here, next to (or pointed at) the same
alerts/window-log files watch_and_score.py is writing.

Usage:
    python dashboard.py --alerts ~/ids_watch/alerts.csv \
        --window-log ~/ids_watch/alerts_windows.csv --port 8090

Then open http://<this-machine-ip>:8090 in a browser (from Kali, Windows,
wherever), while watch_and_score.py keeps running and writing to those files.
"""
import argparse
from pathlib import Path

import pandas as pd
from flask import Flask, jsonify, Response

app = Flask(__name__)

ALERTS_PATH: Path
WINDOW_LOG_PATH: Path
MAX_ALERT_ROWS = 200
MAX_WINDOW_POINTS = 120


def read_csv_safe(path: Path) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame()
    try:
        return pd.read_csv(path)
    except Exception:
        # the watcher may be mid-write; just show nothing new this refresh
        return pd.DataFrame()


@app.route("/api/summary")
def api_summary():
    alerts = read_csv_safe(ALERTS_PATH)
    windows = read_csv_safe(WINDOW_LOG_PATH)

    total_flows = int(windows["flows"].sum()) if not windows.empty else 0
    total_flagged = int(windows["flagged"].sum()) if not windows.empty else 0
    total_windows = len(windows)
    overall_rate = (total_flagged / total_flows) if total_flows else 0.0

    recent_windows = windows.tail(MAX_WINDOW_POINTS).to_dict(orient="records") if not windows.empty else []
    recent_alerts = alerts.tail(MAX_ALERT_ROWS).iloc[::-1].to_dict(orient="records") if not alerts.empty else []

    return jsonify({
        "total_flows": total_flows,
        "total_flagged": total_flagged,
        "total_windows": total_windows,
        "overall_rate": overall_rate,
        "windows": recent_windows,
        "alerts": recent_alerts,
    })


INDEX_HTML = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>IDS Dashboard</title>
<style>
  :root {
    --bg: #0f1115; --panel: #171a21; --border: #2a2e38; --text: #e6e8ec;
    --muted: #8b92a3; --accent: #4f9cff; --danger: #ff5c6c; --ok: #3ddc84;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font-family: -apple-system, Segoe UI, Roboto, sans-serif;
    padding: 24px;
  }
  h1 { font-size: 1.3rem; margin: 0 0 4px; }
  .sub { color: var(--muted); font-size: 0.85rem; margin-bottom: 20px; }
  .cards { display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 20px; }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 18px; min-width: 150px;
  }
  .card .label { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: .04em; }
  .card .value { font-size: 1.6rem; font-weight: 600; margin-top: 4px; }
  .card.danger .value { color: var(--danger); }
  .card.ok .value { color: var(--ok); }
  .panel {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px; margin-bottom: 20px;
  }
  .panel h2 { font-size: 0.95rem; margin: 0 0 12px; color: var(--muted); font-weight: 600; }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th { color: var(--muted); font-weight: 500; }
  tr.flagged-row td { color: var(--danger); }
  #chart { width: 100%; height: 140px; display: block; }
  .empty { color: var(--muted); font-style: italic; padding: 8px 0; }
  .status-dot {
    display: inline-block; width: 8px; height: 8px; border-radius: 50%;
    background: var(--ok); margin-right: 6px; animation: pulse 2s infinite;
  }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .3; } }
</style>
</head>
<body>
  <h1><span class="status-dot"></span>IDS Dashboard</h1>
  <div class="sub" id="meta">loading...</div>

  <div class="cards">
    <div class="card"><div class="label">Windows processed</div><div class="value" id="c-windows">-</div></div>
    <div class="card"><div class="label">Total flows</div><div class="value" id="c-flows">-</div></div>
    <div class="card danger"><div class="label">Flagged flows</div><div class="value" id="c-flagged">-</div></div>
    <div class="card"><div class="label">Overall flag rate</div><div class="value" id="c-rate">-</div></div>
  </div>

  <div class="panel">
    <h2>Attack rate per capture window (most recent last)</h2>
    <svg id="chart"></svg>
  </div>

  <div class="panel">
    <h2>Recent alerts</h2>
    <div id="alerts-table"></div>
  </div>

  <div class="panel">
    <h2>Recent windows</h2>
    <div id="windows-table"></div>
  </div>

<script>
function fmt(n) { return new Intl.NumberFormat().format(n); }
function pct(x) { return (x * 100).toFixed(1) + "%"; }

function renderTable(container, rows, cols, highlightFlagged) {
  if (!rows.length) { container.innerHTML = '<div class="empty">nothing yet</div>'; return; }
  let html = '<table><thead><tr>' + cols.map(c => `<th>${c}</th>`).join('') + '</tr></thead><tbody>';
  for (const row of rows) {
    const isFlagged = highlightFlagged && (row.predicted_attack === 1 || row.flagged > 0);
    html += `<tr class="${isFlagged ? 'flagged-row' : ''}">`;
    for (const c of cols) html += `<td>${row[c] !== undefined ? row[c] : ''}</td>`;
    html += '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

function renderChart(svg, windows) {
  const w = svg.clientWidth || 600, h = 140;
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.innerHTML = "";
  if (!windows.length) return;
  const n = windows.length;
  const barW = w / n;
  windows.forEach((win, i) => {
    const rate = win.attack_rate || 0;
    const barH = Math.max(2, rate * (h - 20));
    const x = i * barW;
    const y = h - barH;
    const color = rate > 0.5 ? "#ff5c6c" : (rate > 0.05 ? "#e8c547" : "#3ddc84");
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", x + 1);
    rect.setAttribute("y", y);
    rect.setAttribute("width", Math.max(1, barW - 2));
    rect.setAttribute("height", barH);
    rect.setAttribute("fill", color);
    const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
    title.textContent = `${win.source_pcap}: ${win.flagged}/${win.flows} flagged (${pct(rate)})`;
    rect.appendChild(title);
    svg.appendChild(rect);
  });
}

async function refresh() {
  let data;
  try {
    const res = await fetch("/api/summary");
    data = await res.json();
  } catch (e) {
    document.getElementById("meta").textContent = "could not reach the dashboard server";
    return;
  }

  document.getElementById("c-windows").textContent = fmt(data.total_windows);
  document.getElementById("c-flows").textContent = fmt(data.total_flows);
  document.getElementById("c-flagged").textContent = fmt(data.total_flagged);
  document.getElementById("c-rate").textContent = pct(data.overall_rate);
  document.getElementById("meta").textContent =
    "updated " + new Date().toLocaleTimeString() + " -- refreshes every 5s";

  renderChart(document.getElementById("chart"), data.windows);

  renderTable(
    document.getElementById("alerts-table"), data.alerts,
    ["detected_at", "source_pcap", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "score"],
    true
  );
  renderTable(
    document.getElementById("windows-table"), [...data.windows].reverse(),
    ["logged_at", "source_pcap", "flows", "flagged", "attack_rate"],
    true
  );
}

refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


def main():
    global ALERTS_PATH, WINDOW_LOG_PATH
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, help="path to the alerts CSV written by watch_and_score.py")
    ap.add_argument("--window-log", required=True, help="path to the per-window stats CSV written by watch_and_score.py")
    ap.add_argument("--host", default="0.0.0.0", help="bind address (0.0.0.0 to reach it from other machines)")
    ap.add_argument("--port", type=int, default=8090)
    args = ap.parse_args()

    ALERTS_PATH = Path(args.alerts)
    WINDOW_LOG_PATH = Path(args.window_log)

    print(f"dashboard reading:\n  alerts     = {ALERTS_PATH.resolve()}\n  window log = {WINDOW_LOG_PATH.resolve()}")
    print(f"open http://<this-machine-ip>:{args.port} in a browser")
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
