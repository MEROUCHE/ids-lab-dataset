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
 
Every false positive across all four family-holdout tests came from a single normal session, `normal-ssh-03`. Checking the other SSH sessions for comparison shows why: `normal-ssh-02`, which was never held out for testing, has the same tiny/fast flow shape as `normal-ssh-03`. The deciding factor is concurrency, not the specific session:
 
| Session | Mean packets/flow | Mean duration | Pattern |
|---|---|---|---|
| normal-ssh-01 | 46.4 | 8,517 ms | sequential, one command at a time |
| normal-ssh-02 | 8.3 | 11 ms | parallel, quick command |
| normal-ssh-03 | 7.9 | 25 ms | parallel, quick command |
| normal-http-07 | 445 | 4,816 ms | varied-size downloads |
 
False alarms were concentrated in flows with few packets and short duration, specifically parallel, quick-command SSH connections (`normal-ssh-02`, `normal-ssh-03`: ~8 packets, 11-25 ms), while sequential SSH usage (`normal-ssh-01`: 46 packets, 8.5 s) and varied HTTP downloads (`normal-http-07`: 445 packets, 4.8 s) did not trigger false alarms. This indicates the issue is not specific to one capture session but to a **traffic shape**: many short, low-packet connections opened close together, a pattern shared by legitimate automation (health checks, monitoring scripts, parallel SSH commands) and by scan/flood attacks alike.
 
Notably, `normal-ssh-02` was present in the training set throughout every Experiment C run (it was never the held-out test session), so the model had already seen benign flows of this exact shape and still misclassified `normal-ssh-03`'s nearly identical ones. This suggests the problem is not simply "the model needs more examples of this shape", it already had some, but that the attack flows it was trained to detect (scan probes, flood packets) occupy much of that same small region of feature space. Packet/byte/timing features alone may not be able to separate the two cases; distinguishing them would likely need additional signal (e.g. payload inspection, port/service context, or connection history) outside this feature set.
 

## Repository layout

```
.
├── notebooks/
│   └── 03_train_on_lab_data.ipynb   # load, label, cap, train, evaluate (3 ways), save model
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

No NFStream needed here unless you're re-extracting new captures (install it on Linux; its native engine is unreliable on Windows, see the lab setup below).

## How to run

1. Flow CSVs are already in `flows/`. Run `notebooks/03_train_on_lab_data.ipynb` top to bottom. It saves the final model and feature list to `models/`.
2. To add your own captures: build the lab (below), capture with `tcpdump`, extract with NFStream, drop the new CSVs into `flows/`, and re-run the notebook, no code changes needed as long as filenames follow `<family>-<type>-<nn>.pcap`.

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

## Relationship to the first project

| | CIC-IDS2017 project | This project |
|---|---|---|
| Data source | Public dataset (2017, different capture tool) | Self-collected lab, own extractor |
| Extractor used for training | Original dataset's tool | NFStream |
| Extractor used for "deployment" | NFStream (mismatch) | NFStream (match) |
| Outcome on live/lab traffic | 0 attacks detected (extractor + feature mismatch) | Recall and precision both measurable, with specific identified weaknesses |

The core lesson carried over: **a classifier generalizes only as well as its training data represents the deployment conditions**, whether that's "same extractor" or "every sub-type of an attack family."

## Roadmap

- [ ] Capture more normal traffic, especially more varied short-lived connection types (to probe the `normal-ssh-03` false-alarm pattern further)
- [ ] Add more httpdos sub-types or more ab-style sessions, to see if recall improves with better within-family coverage
- [ ] Expand brute-force sampling (longer, unthrottled runs) for a less noisy estimate
- [ ] Try features beyond packet/byte/timing counts (e.g. whether NFStream's payload-inspection features help distinguish small-benign from small-malicious connections)
- [ ] Live mode: capture, extract, score, log in a loop
