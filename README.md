# IDS on Lab-Captured Data (NFStream, Train = Deploy Extractor)
 
A follow-up to a first attempt ([ML-Based-Network-Intrusion-Detection-IDS-A-Learning-Project](https://github.com/MEROUCHE/ML-Based-Network-Intrusion-Detection-IDS-A-Learning-Project)) that trained on the public **CIC-IDS2017** dataset and found the resulting model did not transfer to live traffic captured with a different flow extractor (NFStream vs. the tool used to build that dataset). This repo starts over with a different approach: **capture, extract, train and evaluate using the same tool (NFStream) throughout**, so there is no extractor mismatch to fight.
 
> **Status:** first full training/evaluation pass complete on a small, self-collected lab dataset. See [Limitations](#limitations) before drawing conclusions, this is one isolated lab network, not a benchmark.
 
---
 
## What this project does
 
```
VirtualBox lab (Kali attacker + Ubuntu victim, isolated network)
        -> tcpdump captures, one labeled activity per .pcap
        -> NFStream flow extraction (same tool, train and deploy)
        -> Random Forest classifier (benign vs attack)
        -> Evaluated three ways: random split, known-attack/new-session, unseen-attack-family
```
 
## Dataset
 
Self-collected in a VirtualBox lab: Kali Linux (attacker) and Ubuntu Server (victim) on a host-only, isolated network. Every `.pcap` is one labeled activity, named `<family>-<type>-<nn>.pcap`.
 
| Family | Sessions | Flows (before capping) | Examples |
|---|---|---|---|
| normal | 11 | 2,496 | curl downloads (varied sizes/concurrency), ssh commands, scp transfer |
| scan | 4 | 82,675 | `nmap -sS -p-`, `-sT`, `-sV`, `-sU` |
| flood | 2 (+1 unusable) | 54,683 | `hping3` SYN flood, UDP flood |
| httpdos | 3 | 4,975 | ApacheBench (`ab`) floods x2, `slowhttptest` |
| brute | 2 | 42 | `hydra` SSH brute force (1 throttled by sshd, 1 unthrottled) |
 
Two sessions (`normal-icmp-01`, `flood-icmp-01`) each collapsed to a single NFStream flow and were excluded. The four oversized attack sessions were capped at 5,000 flows (random sample within the session) so no one session dominates training.
 
**Flows were not re-labeled by hand.** The label comes entirely from which activity was running during each capture, so a flow mislabeled this way (e.g. a stray background packet during an attack capture) would be a data-quality risk; captures were filtered to `host <attacker-ip>` to minimize this, but it was not independently verified packet by packet.
 
## Results
 
All numbers are for the **attack class** unless stated otherwise. Accuracy is not reported as a headline result, it is misleading on imbalanced data (see the first project for a detailed discussion of why).
 
### Experiment A: random 75/25 split (optimistic baseline)
 
~99.9% precision and recall on both classes. As with the CIC-IDS2017 experiments, this is inflated: flows from the same session resemble each other, so a random split puts near-duplicates on both sides. Not treated as a real performance estimate.
 
### Experiment B: known attack, new session
 
Train on one session of each multi-session family, test on a different session of the same family plus two held-out normal sessions (`normal-http-07`, `normal-ssh-03`), never seen in training.
 
| Class | Precision | Recall |
|---|---|---|
| Normal | 0.893 | 0.976 |
| Attack | 0.999 | 0.994 |
 
Strong result: the model generalizes well to a *new instance* of an attack type it has seen before, with a modest (2.4%) false-alarm rate.
 
### Experiment C: unseen attack family (the honest test)
 
Train with one whole family removed entirely (all its sessions), test on that family plus the two held-out normal sessions.
 
| Family held out | Attack recall | Per-session detail |
|---|---|---|
| scan | 1.000 | all 4 sessions, including UDP and version-detection scans never seen in training |
| flood | ~1.00 | both sessions |
| brute | 0.476 | ssh-01 0.80, ssh-02 0.43 (42 flows total, small sample) |
| **httpdos** | **0.096** | ab-01 0.024, ab-02 0.004, **slowhttptest 0.957** |
 
**httpdos is the key negative finding**, and it reproduces the same pattern seen with CIC-IDS2017's PortScan/Bot: the "httpdos" label covers two very different attack shapes. `slowhttptest` (a low-and-slow attack holding connections open) was caught at 96% even when the entire family was withheld, while `ab` floods (many fast, simple requests) were missed over 99% of the time. **A model generalizes within an attack family only as far as the training examples actually represent its sub-types**, a lesson that held up across two different datasets and two different extractors.
 
### The false-alarm pattern
 
Every false positive across all four family-holdout tests came from a single normal session, `normal-ssh-03`:
 
| Session | Mean packets/flow | Mean duration |
|---|---|---|
| normal-ssh-03 (automated SSH command, many parallel connections) | 7.9 | 25 ms |
| normal-http-07 (varied-size downloads) | 445 | 4,816 ms |
 
`normal-http-07` produced zero false alarms in any test. The model appears to conflate **short, low-packet-count connections in general** with attack traffic, whether they are malicious (a scan probe, a flood packet) or benign (a quick SSH command-and-exit). This is a structural limitation of packet/byte/timing-based features: they don't distinguish "small innocuous connection" from "small malicious connection" on their own.
 
## Live detection demo
 
The final model (`rf_lab_final.joblib`) is deployed in a small live loop: `tcpdump` rotates captures every 30 seconds (IPv4 only, see below), each finished pcap is extracted with NFStream, scored by the model, and any flow predicted as an attack is appended to `alerts.csv` with a timestamp. A per-window stats log (`alerts_windows.csv`, flows/flagged/rate per capture window) is kept alongside it, and a small local web dashboard (`scripts/dashboard.py`) visualizes both in real time: live counters, a bar chart of attack rate per window, and recent-alerts/recent-windows tables.
 
The whole pipeline (capture + scoring + dashboard) starts with one command:
 
```bash
./scripts/run_ids.sh
```
 
which launches all three processes, authenticates `sudo` once up front (needed for `tcpdump`), keeps that authentication refreshed for the duration of the run, and cleans up all three processes on Ctrl+C. Run `./scripts/run_ids.sh -h` for the full list of overridable options (interface, excluded host, rotation interval, model/feature paths, dashboard port). The dashboard is then reachable at `http://<sensor-ip>:8090` from any machine on the lab network.
 
**Capture scope.** The live capture filter excludes the operator's own management host (`not host <ip>`, to avoid the system flagging its own SSH session, see below) and all IPv6 traffic (`not ip6`, see the ICMPv6 finding below). Both exclusions are deliberate, documented scoping decisions, not workarounds hiding a bug.
 
**Scan detection.** Running `nmap -sS` from the attacker VM produced a 30-second capture window of 2,008 flows, of which 2,000 (99.6%) were flagged, all at the maximum confidence score (1.0). The flagged flows show the attacker's IP hitting the victim across dozens of scattered destination ports from a single source port, the expected shape of a SYN scan, and the system logged every one of them correctly with no manual intervention. This confirms the offline results (near-perfect scan recall) hold up against freshly captured, previously unseen traffic running through the full live pipeline rather than a static CSV.
 
**A new false-positive category, found only in live testing.** One flagged flow was `192.168.56.102:68 -> 192.168.56.100:67` over UDP (score 0.72), a DHCP lease request, the Ubuntu VM's own network stack performing routine housekeeping. This traffic has no analog anywhere in the lab's `normal-*` training sessions, which only captured TCP application traffic (HTTP, SSH, SCP). The model had never seen a legitimate low-packet UDP control-plane flow and defaulted to scoring it as anomalous, the same underlying issue as the `normal-ssh-03` finding above (short, low-packet connections are hard to tell apart without richer context), but surfacing in a protocol and traffic category the offline evaluation never exercised. This is a direct, concrete illustration of why live testing matters even after a thorough offline evaluation: training data can look complete and still miss entire classes of ordinary background traffic.
 
**A second, independent confirmation, found during completely idle monitoring (no attacker activity at all).** An IPv6 Neighbor Discovery message (ICMPv6, protocol 58, port 0 on both sides, destination `ff02::2`, the all-routers multicast address) was flagged at maximum confidence (score 1.0). Like the DHCP case, this traffic type has no representation anywhere in the training data, which is exclusively IPv4. Together, the DHCP and ICMPv6 findings show the model's blind spot is not specific to one protocol; it applies broadly to *any* traffic shape or protocol family absent from the lab's normal-traffic captures. Because the live system is explicitly scoped to the traffic the model was trained on, IPv6 traffic is now excluded at capture time (`tcpdump ... not ip6`) rather than silently misclassified; this is a deliberate scoping decision, documented here, not a way of hiding the result.
 
## Repository layout
 
```
.
├── notebooks/
│   └── 03_train_on_lab_data.ipynb   # load, label, cap, train, evaluate (3 ways), save model
├── scripts/
│   ├── run_ids.sh                   # one command: starts capture + watch_and_score.py + dashboard.py together
│   ├── watch_and_score.py           # live loop: watch pcaps -> extract -> score -> alert log + window log
│   └── dashboard.py                 # local Flask dashboard reading the alert/window logs
├── flows/                           # NFStream flow CSVs (included, small, your own lab data)
├── models/                          # NOT included: trained .joblib, feature list (regenerate by running the notebook)
├── pcaps/                           # NOT included: raw captures (large; regenerate via the lab setup below)
├── requirements.txt
├── .gitignore
└── README.md
```
 
## Setup
 
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```
 
No NFStream needed here unless you're re-extracting new captures or running the live system (install it, and `flask`, on Linux; NFStream's native engine is unreliable on Windows, see the lab setup below).
 
## How to run
 
1. Flow CSVs are already in `flows/`. Run `notebooks/03_train_on_lab_data.ipynb` top to bottom. It saves the final model and feature list to `models/`.
2. To add your own captures: build the lab (below), capture with `tcpdump`, extract with NFStream, drop the new CSVs into `flows/`, and re-run the notebook, no code changes needed as long as filenames follow `<family>-<type>-<nn>.pcap`.
3. To run the live system: on the sensor machine (Linux), with a Python environment that has `nfstream`, `pandas`, `joblib`, `scikit-learn`, and `flask` installed, copy `models/` and `scripts/` over and run `./scripts/run_ids.sh`. See "Live detection demo" above.
 
## Lab setup used
 
- Oracle VirtualBox, **host-only** network (isolated from any real network)
- **Kali Linux** (attacker): `nmap`, `hping3`, `hydra`, `apache2-utils` (ab), `slowhttptest`
- **Ubuntu Server** (victim): Python HTTP server on port 8080, SSH
- Captures: `tcpdump`, filtered to the attacker's IP and wrapped in `timeout`, one activity per file
- Flow extraction: `nfstream` (`NFStreamer(..., statistical_analysis=True, n_dissections=0)`), run on the Kali VM since NFStream's native engine does not install reliably on Windows
 
> **Ethics and legality:** every attack here was run against my own VMs on an isolated network I control. Do not run any of these commands against systems you do not own or do not have explicit written permission to test.
 
## Limitations
 
- **One isolated two-VM lab.** Only one source IP for normal traffic and one for attacks; a real network has far more variety in both. Scores here are likely optimistic for the same reason the CIC-IDS2017 random split was optimistic.
- **`brute` is a tiny class** (42 flows total across 2 sessions). SSH authentication failures collapsed into very few NFStream flows, and one of the two capture sessions was additionally cut short by the target's own connection-rate limiting (OpenSSH `MaxStartups`/similar). Any number on this family is a demonstration, not a reliable estimate.
- **ICMP floods and pings each collapsed into a single NFStream flow** and were excluded entirely; this behavior is itself worth noting if ICMP-based attacks matter for a deployment.
- **Normal traffic is still small (2,496 flows) and repetitive** (curl loops, ssh, scp, ping), far less varied than a real network's background traffic.
- **Capping (5,000 flows per session)** reduces four oversized attack sessions to a random sample; this keeps training balanced but means the model doesn't see every captured example from those sessions.
- **Labels are activity-based, not flow-verified.** A flow is labeled by what was running during its capture window, not independently confirmed to be part of that activity.
- **httpdos recall is highly sub-type dependent** (see Results); the aggregate family-level number hides a 96%-vs-2% split between its two attack styles.
- **No non-TCP-application traffic in the normal training data.** The lab's `normal-*` sessions are all HTTP/SSH/SCP over TCP; DHCP, ARP, NTP, IPv6 control traffic, and other UDP/non-TCP protocols were never represented. The live demo found this gap independently twice (a benign DHCP renewal and an IPv6 Neighbor Discovery message, both flagged as attacks, see Live detection demo), and IPv6 is now excluded from live capture scope entirely as a result, which should be stated plainly if the system is ever extended to cover IPv6 networks.
 
## Relationship to the first project
 
| | CIC-IDS2017 project | This project |
|---|---|---|
| Data source | Public dataset (2017, different capture tool) | Self-collected lab, own extractor |
| Extractor used for training | Original dataset's tool | NFStream |
| Extractor used for "deployment" | NFStream (mismatch) | NFStream (match) |
| Outcome on live/lab traffic | 0 attacks detected (extractor + feature mismatch) | Recall and precision both measurable, with specific identified weaknesses |
 
The core lesson carried over: **a classifier generalizes only as well as its training data represents the deployment conditions**, whether that's "same extractor" or "every sub-type of an attack family."
 
## Roadmap
 
- [x] Live mode: capture, extract, score, log in a loop (`scripts/watch_and_score.py`); validated against a real `nmap -sS` scan
- [x] Live dashboard and single-command launcher (`scripts/dashboard.py`, `scripts/run_ids.sh`)
- [x] Scoped live capture to IPv4 only, after the DHCP/ICMPv6 false-positive findings
- [ ] Capture more normal traffic, especially more varied short-lived connection types (to probe the `normal-ssh-03` false-alarm pattern further) and non-TCP background traffic (DHCP, ARP, NTP) to close the gap found in the live demo, as an alternative to excluding it from scope
- [ ] Add more httpdos sub-types or more ab-style sessions, to see if recall improves with better within-family coverage
- [ ] Expand brute-force sampling (longer, unthrottled runs) for a less noisy estimate
- [ ] Try features beyond packet/byte/timing counts (e.g. whether NFStream's payload-inspection features help distinguish small-benign from small-malicious connections)
 
