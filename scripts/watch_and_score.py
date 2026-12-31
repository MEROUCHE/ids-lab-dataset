"""Live IDS loop: watch a directory for finished pcaps, extract flows with
NFStream, score them with the saved Random Forest, and append flagged flows
to an alert log.

Run this on the machine doing the capture (Linux; NFStream's native engine
is unreliable on Windows). Pair it with a capture process writing rotating
pcaps into WATCH_DIR, e.g.:

    sudo tcpdump -i enp0s3 -G 30 -w /var/log/ids/capture-%Y%m%d-%H%M%S.pcap

Usage:
    python watch_and_score.py --watch-dir /var/log/ids --model ../models/rf_lab_final.joblib \
        --features ../models/lab_feature_cols.json --alerts ../alerts.csv

Press Ctrl+C to stop.
"""
import argparse
import json
import shutil
import sys
import time
from pathlib import Path

import joblib
import pandas as pd
from nfstream import NFStreamer

ID_COLS = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol"]

# A file is only processed once it hasn't been modified for this long,
# so we don't read a pcap tcpdump is still actively writing.
QUIET_SECONDS = 10
POLL_SECONDS = 5
MIN_SIZE_BYTES = 24  # a valid pcap has at least a 24-byte global header


def is_ready(path: Path) -> bool:
    st = path.stat()
    age = time.time() - st.st_mtime
    return age >= QUIET_SECONDS and st.st_size >= MIN_SIZE_BYTES


def extract_flows(pcap: Path) -> pd.DataFrame:
    return NFStreamer(source=str(pcap), statistical_analysis=True, n_dissections=0).to_pandas()


def score(flows: pd.DataFrame, model, feature_cols: list[str]) -> pd.DataFrame:
    missing = [c for c in feature_cols if c not in flows.columns]
    if missing:
        raise ValueError(f"flow data is missing expected columns: {missing}")

    X = flows[feature_cols]
    pred = model.predict(X)
    proba = model.predict_proba(X)[:, 1]

    out = flows[[c for c in ID_COLS if c in flows.columns]].copy()
    out["predicted_attack"] = pred
    out["score"] = proba
    return out


def append_alerts(scored: pd.DataFrame, pcap_name: str, alerts_path: Path) -> int:
    flagged = scored[scored["predicted_attack"] == 1].copy()
    if flagged.empty:
        return 0

    flagged.insert(0, "detected_at", pd.Timestamp.now("UTC").isoformat())
    flagged.insert(1, "source_pcap", pcap_name)

    header_needed = not alerts_path.exists()
    flagged.to_csv(alerts_path, mode="a", header=header_needed, index=False)
    return len(flagged)


def append_window_log(window_log_path: Path, pcap_name: str, n_flows: int, n_flagged: int) -> None:
    row = pd.DataFrame([{
        "logged_at": pd.Timestamp.now("UTC").isoformat(),
        "source_pcap": pcap_name,
        "flows": n_flows,
        "flagged": n_flagged,
        "attack_rate": (n_flagged / n_flows) if n_flows else 0.0,
    }])
    header_needed = not window_log_path.exists()
    row.to_csv(window_log_path, mode="a", header=header_needed, index=False)


def process_one(pcap: Path, model, feature_cols: list[str], alerts_path: Path, processed_dir: Path,
                 failed_dir: Path, window_log_path: Path) -> None:
    try:
        flows = extract_flows(pcap)
    except Exception as e:
        print(f"[!] failed to extract {pcap.name}: {e} -- moving to failed/ (won't retry)", file=sys.stderr)
        failed_dir.mkdir(parents=True, exist_ok=True)
        shutil.move(str(pcap), str(failed_dir / pcap.name))
        return

    if flows is None or flows.empty:
        print(f"[.] {pcap.name}: 0 flows")
        append_window_log(window_log_path, pcap.name, 0, 0)
    else:
        scored = score(flows, model, feature_cols)
        n_alerts = append_alerts(scored, pcap.name, alerts_path)
        print(f"[.] {pcap.name}: {len(flows)} flows, {n_alerts} flagged "
              f"({scored['predicted_attack'].mean():.1%} attack rate)")
        append_window_log(window_log_path, pcap.name, len(flows), n_alerts)

    processed_dir.mkdir(parents=True, exist_ok=True)
    shutil.move(str(pcap), str(processed_dir / pcap.name))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--watch-dir", required=True, help="directory where rotating pcaps are written")
    ap.add_argument("--model", required=True, help="path to the saved .joblib model")
    ap.add_argument("--features", required=True, help="path to the feature_cols .json used to train the model")
    ap.add_argument("--alerts", default="alerts.csv", help="path to the alert log CSV (appended to)")
    ap.add_argument("--window-log", default=None,
                    help="path to a per-window stats CSV (appended to); defaults to alerts path with "
                         "'_windows' inserted before the extension. Powers the dashboard's traffic-volume view.")
    ap.add_argument("--processed-subdir", default="processed", help="subdirectory of watch-dir to move handled pcaps into")
    args = ap.parse_args()

    watch_dir = Path(args.watch_dir)
    processed_dir = watch_dir / args.processed_subdir
    failed_dir = watch_dir / "failed"
    alerts_path = Path(args.alerts)
    window_log_path = Path(args.window_log) if args.window_log else alerts_path.with_name(
        alerts_path.stem + "_windows" + alerts_path.suffix)

    model = joblib.load(args.model)
    feature_cols = json.load(open(args.features))
    print(f"loaded model with {len(feature_cols)} features, watching {watch_dir.resolve()}")
    print(f"alerts -> {alerts_path.resolve()}")
    print(f"window log -> {window_log_path.resolve()}")

    try:
        while True:
            pcaps = sorted(
                p for p in watch_dir.glob("*.pcap")
                if p.is_file() and is_ready(p)
            )
            for pcap in pcaps:
                process_one(pcap, model, feature_cols, alerts_path, processed_dir, failed_dir, window_log_path)

            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
