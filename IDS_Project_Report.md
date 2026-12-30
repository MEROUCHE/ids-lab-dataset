# Machine Learning for Network Intrusion Detection: A Learning Project

**A report on building, evaluating, and deploying a flow-based intrusion detection system**

---

## Abstract

This report documents a self-directed learning project to understand how machine learning is applied to network intrusion detection (IDS), built from no prior background in machine learning. The project proceeds in two stages. First, a classifier is trained and evaluated on the public CIC-IDS2017 dataset, where a naive random train/test split is shown to produce a misleadingly optimistic result (99.6% attack recall), while splitting by attack family exposes the real weakness of the approach: the model generalizes poorly to attack types it has not seen during training (recall falling as low as 0% for some families). An attempt to deploy this model against live traffic captured in a VirtualBox lab fails outright, because the flow-extraction tool used for live capture (NFStream) computes features differently from the tool that produced the original dataset, a mismatch in both feature definitions and timing resolution. Second, the project builds its own dataset entirely within the lab, capturing and labelling traffic with the same tool used for live detection, removing the extractor mismatch. This model is evaluated three ways (a random split, a held-out capture session of a known attack type, and a held-out entire attack family) and is finally deployed in a live detection loop that captures traffic, extracts flows, scores them, and logs alerts in near real time. The live system correctly detects a port scan with 99.6% recall and, in doing so, surfaces a new failure mode invisible to offline evaluation: a benign DHCP renewal is misclassified as an attack, because the training data contained no non-TCP background traffic. The project's central finding, observed independently on two datasets and in both offline and live settings, is that a classifier's apparent performance depends entirely on how representative its training data is of what it will actually see, and that this representativeness must be checked deliberately, since a high accuracy score gives no information about it on its own.

---

## 1. Introduction

### 1.1 Motivation and goals

An Intrusion Detection System (IDS) monitors network traffic and flags activity that looks malicious. A related system, an Intrusion Prevention System (IPS), goes further and actively blocks such traffic. This project set out to build and understand a machine-learning-based IDS, as a personal project and part of a university assignment, undertaken with no prior background in machine learning.

Given the lack of ML background, the explicit goal was not to produce a state-of-the-art detector, but to understand *the workflow*: how data becomes features, how a model is trained and evaluated, and, critically, how to tell the difference between a model that works and a model that only appears to work. This last point became the throughline of the whole project.

### 1.2 Scope

The project deliberately narrows its scope in several ways:

- **Detection only, not prevention.** The system is built as an IDS (detect and alert), not an IPS (detect and block). Blocking traffic automatically risks disrupting legitimate activity if the model is wrong, and this risk is best addressed only after a detector's behavior is well understood.
- **Network-based, flow-level detection.** Traffic is analyzed as flows (aggregated statistics of one connection: packet counts, byte counts, timing, flag counts) rather than individual packets or deep packet inspection.
- **Binary classification.** The model predicts "benign" or "attack," not a specific attack type, although attack-type labels are retained throughout for analysis.
- **Supervised learning.** The model is trained on labelled examples of benign and attack traffic, as opposed to the unsupervised ("anomaly detection") approach, which was tried as a comparison point and is reported in Section 3.5.

### 1.3 Ethics and legality

All offensive techniques described in this report (port scanning, denial-of-service floods, brute-force login attempts) were executed exclusively against virtual machines created, owned, and controlled by the author, on an isolated, host-only virtual network with no connection to any production system or third-party infrastructure. None of the methods described here were used, or are intended to be used, against any system the author does not own or have explicit written permission to test.

### 1.4 Report structure

Section 2 covers the machine learning background needed to follow the rest of the report. Section 3 describes the first stage of the project: training and evaluating on the public CIC-IDS2017 dataset. Section 4 describes the attempt to deploy that model against live traffic, and why it failed. Section 5 describes the second stage: building a lab environment and a self-collected dataset. Section 6 presents the training and evaluation results on that dataset. Section 7 describes the live detection system and its results. Section 8 discusses limitations. Section 9 concludes.

---

## 2. Background

### 2.1 The standard machine learning workflow

Every experiment in this project follows the same basic loop, learned first on a small practice dataset (the classic Titanic survival-prediction exercise) before being applied to network data:

1. **Clean the data** — handle missing values, remove duplicates, fix data types.
2. **Choose a target and features** — decide what to predict (the target) and what information to predict it from (the features).
3. **Split the data** — separate it into a training set (used to fit the model) and a held-out set (used to check how well it generalizes).
4. **Fit a model** — let the algorithm learn patterns from the training data.
5. **Predict** — apply the fitted model to the held-out data.
6. **Evaluate** — measure how good the predictions were.

The project's central lesson lives almost entirely in step 3 and step 6: *how* data is split determines what a score in step 6 actually means.

### 2.2 Classification and its metrics

Predicting a category (benign vs. attack) is a **classification** problem, as distinct from **regression** (predicting a number, such as a price). Classification is evaluated with different tools than regression, and this project relies on:

- **Accuracy** — the fraction of predictions that are correct. Reported here only for context, never as a headline metric, because it is misleading when one class is much rarer than the other (see below).
- **Precision** — of everything flagged as an attack, what fraction really was one. Low precision means many false alarms.
- **Recall** — of all real attacks, what fraction was caught. Low recall means attacks are being missed.
- **Confusion matrix** — a table of true positives, false positives, true negatives, and false negatives, which precision and recall are computed from.
- **F1 score** — a single number balancing precision and recall.

### 2.3 Why accuracy is misleading here

Network traffic is naturally imbalanced: the large majority of traffic is benign. Across the datasets in this project, benign traffic made up 85–99% of all flows. A trivial model that always predicts "benign" would score 85–99% accuracy while catching zero attacks. Every result in this report is therefore reported with precision and recall for the attack class specifically, and accuracy is mentioned only to illustrate this exact trap when it is relevant.

### 2.4 Data leakage and the splitting problem

**Data leakage** occurs when information that would not be available at real prediction time ends up influencing training, inflating the apparent performance of a model. The most consequential form of leakage in this project is a subtler one: when a **random** train/test split is used on data where many examples are near-duplicates of each other (for instance, many flows from the same prolonged attack, which look almost identical to one another), a random split places near-identical examples on both sides. The model can then appear to "detect" an attack type by having effectively already seen it, rather than by learning the general signature of that type of attack. This project repeatedly found that random splits produce scores around 99%, while splits that separate by *capture session* or *attack family* produce far lower, more honest scores. This single idea, more than any specific algorithm or feature, is the project's main empirical finding.

### 2.5 Feature selection

A feature is any input given to the model. This project excludes several categories of column from the feature set in every experiment:

- **Identifiers** (IP addresses, MAC addresses, ports, flow IDs) — these are unique or near-unique per row and would let the model memorize specific hosts rather than learn general attack behavior.
- **The target itself**, and anything that encodes it indirectly (for example, a `source` column recording which labelled capture file a row came from, which would let the model infer the label from the file rather than from the traffic itself).
- **Constant columns** — columns with the same value in every row carry no information.

### 2.6 Models used

- **Random Forest** — an ensemble of decision trees, each trained on a random subset of the data and features, with predictions combined by majority vote. Used as the primary model throughout, for its strong default performance and interpretable feature importances.
- **Gradient Boosting** (`HistGradientBoostingClassifier`) — an ensemble built sequentially, where each tree corrects the errors of the previous ones. Compared against Random Forest in Section 3.4.
- **Isolation Forest** — an unsupervised anomaly-detection model, trained only on benign traffic, that scores how "unusual" a new example looks. Compared against the supervised approach in Section 3.5.

---

## 3. Stage 1: CIC-IDS2017

### 3.1 Dataset

CIC-IDS2017 is a widely used public IDS research dataset, built from five days of simulated network traffic including both benign activity and a range of attacks (DoS, DDoS, port scanning, brute force, web attacks, infiltration, and botnet traffic). The version used here was supplied as eight Parquet files, one per capture day/attack type, with:

- **2,313,810 total rows**, 79 columns after loading (including a `source` column added to track which file each row came from)
- **85.5% benign, 14.5% attack**, across 15 distinct labels
- **No duplicates, infinite values, or missing values** in this particular release
- **8 constant columns**, dropped immediately as uninformative
- **69 usable features** after removing the label, the source column, and the constant columns

The smallest attack classes (Infiltration: 36 rows, SQL Injection: 21 rows, Heartbleed: 11 rows) were too small to analyze individually and were folded into a single binary "attack" label alongside the larger classes.

### 3.2 Methodology

A Random Forest classifier (100 trees) was trained and evaluated under three different splitting strategies, each testing a different question:

1. **Random 80/20 split** — "how well does the model separate benign from attack, point-blank?" This is the standard, naive approach, and is reported here specifically to demonstrate why it over-states real performance.
2. **Split by capture file, holding out three attack families (DDoS, PortScan, Botnet) entirely** — "can the model detect attack types it never saw during training?"
3. **Split by capture file, holding out only two families (PortScan, Botnet)**, with the third (DDoS) available in training — "does giving the model a related attack family help it detect a withheld one?"

### 3.3 Results

**Table 1. Attack-class performance of a Random Forest classifier under three evaluation strategies.**

| Split | Attack recall | Attack precision | Notes |
|---|---|---|---|
| Random 80/20 | 99.55% | 99.71% | Inflated: near-duplicate flows appear on both sides of the split |
| Hold out DDoS, PortScan, Botnet | 59.4% | 99.86% | DDoS: 61%, PortScan: 6%, **Bot: 0%** |
| Hold out PortScan, Botnet only | 4.4% | 61.6% | Bot: 0%, PortScan: 7.6% |

The random split's apparent near-perfect performance collapses as soon as the model is tested against attack families it has not trained on. Critically, adding a related attack family (DDoS) to the training set in the third experiment did not improve detection of the withheld families (PortScan and Bot remained almost entirely undetected), indicating that the model's apparent skill in the second experiment on DDoS itself does not transfer to structurally different attacks, even within the same broad category of "flooding/scanning" traffic.

**Feature importance.** The Random Forest's most heavily relied-upon features were packet-length statistics (standard deviation, variance, maximum) and inter-arrival timing statistics (idle time, forward inter-arrival time). This detail becomes important in Section 4, where it is shown that these specific features are the hardest to reproduce faithfully with a different flow-extraction tool.

### 3.4 Does a stronger model fix this? Gradient boosting comparison

Since the recall on unseen attack families was poor, a natural question is whether a more powerful algorithm would generalize better. `HistGradientBoostingClassifier` was trained and evaluated under the same three splits.

**Table 2. Random Forest vs. gradient boosting, attack-class recall.**

| Split | Random Forest | Gradient Boosting |
|---|---|---|
| Random 80/20 | 99.55% | 99.61% |
| Hold out DDoS, PortScan, Botnet | 59.4% (DDoS: 61%) | **0.11%** (DDoS: 0.02%) |
| Hold out PortScan, Botnet only | 4.4% | 5.3% |

The two algorithms tie on the easy, random-split evaluation, where there is little room for improvement regardless. On the honest, held-out-family evaluation, gradient boosting performed *dramatically worse* than Random Forest on DDoS specifically (0.02% vs. 61% recall), despite being, in principle, a more expressive model. The most plausible explanation is that gradient boosting fit the specific training attacks (DoS Hulk, GoldenEye, Slowloris) more tightly than Random Forest did, at the cost of generalizing worse to a related but distinct attack (DDoS) that happened to be excluded. This is a useful negative result: **a more powerful model does not fix a coverage problem in the training data, and can make it worse.** Random Forest was retained as the primary model for the remainder of the project on this basis.

### 3.5 Does an unsupervised approach fix this? Isolation Forest comparison

A second natural question is whether an anomaly-detection approach, trained only on benign traffic and flagging anything that looks statistically unusual, would catch attack types a supervised classifier has never seen.

An Isolation Forest was trained on a sample of benign flows and evaluated on the same held-out-family test set used in Section 3.3's second experiment.

**Table 3. Random Forest (supervised) vs. Isolation Forest (unsupervised anomaly detection), held-out-family test.**

| | Random Forest | Isolation Forest |
|---|---|---|
| Attack recall | 59.4% | 5.9% |
| Attack precision | 99.86% | 40.4% |
| False alarms (of ~385k benign flows) | 112 | 11,456 |

The Isolation Forest performed substantially worse on every measure: lower recall, lower precision, and over 100 times as many false alarms. To understand why, the ranking quality of its anomaly score (independent of any particular decision threshold) was measured using the Area Under the ROC Curve (AUC), where 0.5 represents no discriminative signal at all and 1.0 is perfect:

**Table 4. Isolation Forest anomaly-score AUC, by attack family.**

| Family | AUC |
|---|---|
| DDoS | 0.787 |
| PortScan | 0.594 |
| Bot | 0.545 |

The anomaly score carried moderate signal for DDoS but almost none for PortScan and Bot, the exact two families the supervised model also struggled with. This rules out "the decision threshold was simply wrong" as an explanation and confirms that, for these specific attack types, the packet/byte/timing features used throughout this project do not separate them from benign traffic well, under either a supervised or an unsupervised approach.

### 3.6 Threshold tuning

A final, cheap intervention was tried on the supervised model: lowering the probability threshold at which a flow is classified as an attack, which trades precision for recall.

**Table 5. Effect of lowering the classification threshold, held-out-family test.**

| Threshold | Attack precision | Attack recall |
|---|---|---|
| 0.50 (default) | 99.86% | 61.00% |
| 0.30 | 99.68% | 62.04% |
| 0.10 | 91.68% | 62.73% |
| 0.05 | 88.86% | 63.78% |

Even an aggressive threshold reduction (0.5 to 0.05) bought only about 3 percentage points of recall, at the cost of a sharp fall in precision (99.86% to 88.86%). This indicates the model was not merely *uncertain* about the attacks it missed; it was **confidently wrong**, assigning them probabilities near zero. No threshold adjustment can recover a model's miss when its confidence in that miss is high, which is why this intervention, alongside gradient boosting and Isolation Forest, failed to close the generalization gap.

### 3.7 Section summary

Four independent attempts to improve generalization to unseen attack types (lowering the decision threshold, switching to a different algorithm, switching to an unsupervised approach, and adding a related attack family to training) all failed on the hardest cases (PortScan, Bot). The consistent conclusion is that **the limitation lies in what the training data represents, not in the choice or tuning of the model.** A classifier trained on specific attack examples learns the shape of those specific examples, and this does not automatically transfer to attacks with a different shape, even within the same nominal category.

---

## 4. Attempted Live Deployment: Why It Failed

With a trained model in hand, the next step was to test it against traffic captured in a live lab environment (described fully in Section 5), rather than the static CIC-IDS2017 files. This required extracting flow features from captured packets (`.pcap` files) using a flow-extraction tool. **NFStream** was selected for this role, since CICFlowMeter (the tool that produced the original dataset) is a less portable, Java-based tool, while NFStream is a modern, actively maintained, Python-based alternative.

### 4.1 Feature compatibility check

Before trusting any prediction, the 69 features used by the CIC-IDS2017 model were checked against what NFStream could reproduce from the lab's captured traffic. This produced three categories of problem:

**Missing features (14 of 69).** NFStream does not compute several features present in the dataset at all: idle/active connection-state timing, TCP header lengths, initial TCP window sizes, and a few others. These were simply unavailable.

**Packet-size definition mismatch (17 of 69).** The dataset's packet-length statistics did not match NFStream's. For example, a SYN port-scan probe (which carries no payload) was expected to show a packet length near zero. Instead, the CIC-IDS2017 training data showed a *mean* forward packet length of 189.7 bytes for PortScan attacks, while NFStream reported exactly 60 bytes (IP + TCP headers with no payload) for the equivalent lab-captured scan probes. Neither of these matches a "payload-only" definition cleanly, and the discrepancy could not be resolved with a simple constant offset.

**Time-resolution mismatch (18 of 69).** NFStream records timing in whole milliseconds; the CIC-IDS2017 dataset appears to use microsecond resolution. This matters enormously for short flows: checking the dataset directly, **69% of its own PortScan attack flows last under 1 millisecond**, meaning the majority of the exact attack type the model was meant to detect would be rounded to a duration of zero under NFStream, a value that essentially never occurs in the dataset's own benign traffic (0% of benign flows have zero duration) and therefore represents a value the model has never been trained to interpret correctly.

Of the 69 original features, only **16** (packet counts, TCP flag counts, and a couple of ratio features) could be computed identically by both tools.

### 4.2 Retraining on the compatible feature subset

A new Random Forest was trained using only these 16 universally-compatible features, to see whether a reduced but trustworthy feature set could still work.

**Table 6. Effect of restricting to the 16 extractor-compatible features.**

| Split | 69 features | 16 features |
|---|---|---|
| Random 80/20, attack recall | 99.55% | 87.0% |
| Random 80/20, attack precision | 99.71% | 94.0% |
| Hold out 3 families, attack recall | 59.4% | 67.7% |
| Hold out 3 families, attack precision | 99.86% | 97.6% |
| Hold out 2 families, attack recall | 4.4% | 3.4% |
| Hold out 2 families, false alarms (of ~292k benign) | 93 | 4,585 |

The reduced feature set lost substantial recall on the easy evaluation (as expected, losing the strongest features), and its false-alarm rate on the hardest evaluation rose by roughly 50-fold (93 to 4,585), because counts and flags alone carry far less information than the richer, incompatible features they replaced.

### 4.3 Deployment against lab-captured traffic

The 16-feature model was then run against flows extracted from real lab captures: 41 benign flows, 65,535 port-scan flows (`nmap -sS -p-`), and 56,816 SYN-flood flows (`hping3`).

**Result: the model flagged 0 of 122,351 lab attack flows as attacks.**

Investigating why revealed two compounding causes:

1. **The dataset's own attack flows are structurally unlike the lab's attacks on the dimension that matters most.** DDoS flows in CIC-IDS2017 are overwhelmingly long and multi-packet (only 0.1% last under 1ms or have 2 or fewer packets), whereas the lab's `hping3` SYN flood is made almost entirely of single-packet, sub-millisecond flows (31.6% at exactly 0ms duration). These are different attacks in all but name.
2. **A direct comparison of mean feature values** between CIC-IDS2017's own PortScan attacks and the lab's `nmap` scan showed the two did not merely differ in degree but in *kind*: the dataset's PortScan flows average 2.4 forward packets with the PSH flag typically set and the SYN flag essentially never set; the lab's SYN-scan flows are, by definition, exactly 1 packet with the SYN flag set and the PSH flag never set. A model trained to recognize the first pattern has no reason to recognize the second.

### 4.4 Section conclusion

A model trained to near-perfect offline accuracy on a public dataset flagged literally zero attacks when deployed against live traffic from a different capture tool and a different (if superficially similar) attack. This is not a failure of the model's accuracy; it is a failure of the entire premise that the public dataset represented the deployment environment. This finding motivated the pivot described in the next section: build and label a dataset using the *same* extraction tool intended for deployment, removing this entire category of error by construction.

---

## 5. Stage 2: A Self-Collected Lab Dataset

### 5.1 Lab environment

A virtual lab was constructed in Oracle VirtualBox:

- **Attacker:** Kali Linux, providing `nmap`, `hping3`, `hydra`, `apache2-utils` (ApacheBench), and `slowhttptest`.
- **Victim:** Ubuntu Server, running a Python HTTP server on port 8080 and an SSH server.
- **Network:** both machines connected via a VirtualBox host-only network, isolated from any production or external network. All attacks described below were executed exclusively within this isolated environment.

### 5.2 Capture methodology

Each labelled example corresponds to exactly one `.pcap` file, capturing exactly one activity, following the naming convention `<family>-<type>-<nn>.pcap` (for example, `scan-syn-01.pcap`). Captures were made with `tcpdump`, filtered to the attacker's IP address and wrapped in a `timeout` to prevent runaway files. Flows were extracted from each pcap using the same NFStream configuration intended for live deployment (`statistical_analysis=True`), ensuring the extractor used for training and the extractor used for detection would always be identical.

Five traffic families were captured:

- **normal** — varied HTTP downloads (single and parallel clients, varied file sizes, with and without connection reuse), SSH command execution (sequential and parallel), and file transfer via SCP.
- **scan** — `nmap` in SYN (`-sS`), connect (`-sT`), version-detection (`-sV`), and UDP (`-sU`) modes, plus an additional aggressive scan (`-A -T4`) captured later as an out-of-sample test.
- **flood** — SYN floods and UDP floods via `hping3`.
- **httpdos** — HTTP-layer denial of service via two different tools: ApacheBench (`ab`, a fast, high-volume request flooder) and `slowhttptest` (a "low and slow" attack that holds many connections open with minimal data).
- **brute** — SSH brute-force login attempts via `hydra`.

### 5.3 Data quality issues encountered and resolved

Several practical issues arose during collection, each instructive in its own right:

- **ICMP traffic collapsed to a single flow.** Both a benign ping session and an ICMP flood were each represented by NFStream as exactly one flow, regardless of how many packets were sent, since NFStream aggregates by (source, destination, protocol) rather than per-packet for ICMP in the way it does for TCP/UDP connections. Both ICMP sessions were excluded from quantitative analysis as a result and are noted here only as an observation.
- **SSH brute-force attempts produced very few distinct flows.** Of two capture sessions totalling several hundred login attempts, only 42 distinct flows were extracted in total. In addition, one capture session was found to have been cut short because the victim's SSH daemon began actively refusing connections after detecting repeated authentication failures (a default rate-limiting behavior), demonstrating a real target defense mechanism inadvertently captured in the dataset. The brute-force class is consequently small and its per-class results should be read with appropriate caution throughout.
- **Class imbalance from easily-generated attack traffic.** A single `nmap -sS -p-` scan session alone produced 61,480 flows, while the full set of normal-traffic sessions combined produced only 2,497. The four largest attack sessions were capped at 5,000 flows each (via random sampling within the session) before training, to prevent any single session from dominating the learned model.

### 5.4 Final dataset composition

After exclusions and capping, the dataset used for training comprised:

**Table 7. Composition of the self-collected lab dataset.**

| Family | Sessions | Flows (after capping) |
|---|---|---|
| normal | 11 | 2,496 |
| scan | 4 | ~17,500 (capped) |
| flood | 2 | 10,000 (capped) |
| httpdos | 3 | 4,975 |
| brute | 2 | 42 |

Features were defined as all NFStream statistical columns (packet/byte counts, packet-size statistics, inter-arrival timing statistics, TCP flag counts), excluding identifiers (IP addresses, MAC addresses, ports), raw timestamps, and constant columns, leaving 49 features.

---

## 6. Stage 2 Results: Training and Evaluation

A Random Forest classifier (200 trees) was trained and evaluated three ways, mirroring the methodology of Section 3 but on the self-collected data.

### 6.1 Experiment A: random split

A random 75/25 split achieved approximately 99.9% precision and recall on both classes. As with CIC-IDS2017, this is treated strictly as an optimistic upper bound rather than a real performance estimate, for the same reason: near-identical flows from the same capture session appear on both sides of a random split.

### 6.2 Experiment B: known attack, new session

Here, the model was trained on one capture session of each multi-session family and tested on a *different* session of the same family (different random ports, different exact timing), plus two entirely held-out normal sessions never seen in training.

**Table 8. Known-attack, new-session evaluation.**

| Class | Precision | Recall |
|---|---|---|
| Normal | 89.3% | 97.6% (8 false alarms out of 335 normal flows) |
| Attack | 99.9% | 99.4% (39 missed out of 6,459 attack flows) |

This result is strong: the model generalizes well to a genuinely new instance of an attack type it has already learned, with a modest false-alarm rate on unseen normal traffic.

### 6.3 Experiment C: unseen attack family

Here, one entire attack family (all of its sessions) was withheld from training, and the model was tested on that family plus the same two held-out normal sessions.

**Table 9. Unseen-family evaluation, attack-class recall, and normal-class false-alarm rate.**

| Family held out | Attack recall | Per-session detail | Normal false-alarm rate |
|---|---|---|---|
| scan | 100.0% | all 4 sessions caught, including a UDP scan and version-detection scan not represented in any other family | low |
| flood | ~100.0% | both sessions caught | 6.9% (23 of 335) |
| brute | 47.6% | ssh-01: 80%, ssh-02: 43% (42 flows total; small sample) | 2.4% (8 of 335) |
| **httpdos** | **9.6%** | **ab-01: 2.4%, ab-02: 0.4%, slowhttptest: 95.0%** | (not separately isolated) |

The `scan` and `flood` families transferred almost perfectly even when withheld entirely, likely because this lab's isolated, low-traffic network makes these attack shapes (many short connections, many destination ports, or very high packet rates) easy to distinguish from the lab's limited set of normal activities; this ease is itself a limitation discussed in Section 8.

The `httpdos` result is the most important negative finding of this stage, and it **reproduces, in a completely independent dataset, the same generalization failure found with CIC-IDS2017's PortScan/Bot families.** The label "httpdos" was applied to two tools with fundamentally different traffic shapes: ApacheBench generates many fast, simple, complete HTTP requests, while `slowhttptest` deliberately holds connections open with minimal, trickling data. When the entire family was withheld, the model trained on neither variant caught the slow-attack-shaped `slowhttptest` flows at 95% (because its training data, drawn from other families, apparently contained enough examples of "long-held, low-data connections" to generalize to it), but almost completely missed the ApacheBench flood flows. This confirms, on new data and in a different lab, that **a classifier's recall within a nominal attack family is governed by how well the training data's sub-types cover the family's actual variety, not by the family label itself.**

### 6.4 The false-alarm investigation

Every single false positive across all four family-holdout experiments traced back to one normal session, `normal-ssh-03`. Investigating why, by comparing its flow statistics against the other SSH sessions, revealed the mechanism:

**Table 10. Flow statistics by SSH session pattern.**

| Session | Mean packets/flow | Mean duration | Pattern |
|---|---|---|---|
| normal-ssh-01 | 46.4 | 8,517 ms | sequential, one command at a time |
| normal-ssh-02 | 8.3 | 11 ms | parallel, quick command |
| normal-ssh-03 | 7.9 | 25 ms | parallel, quick command |
| normal-http-07 (for comparison) | 445.0 | 4,816 ms | varied-size downloads |

The deciding factor was not which specific session was used, but a **traffic shape**: SSH sessions where many quick commands are run in parallel produce short, low-packet flows (around 8 packets, 11-25ms), while sequential SSH use produces much larger flows. Notably, `normal-ssh-02` shares this same "small/fast" shape and was present in the training set throughout every Experiment C run, yet the model still misclassified `normal-ssh-03`'s near-identical flows. This indicates the issue is not simply a lack of training examples of this shape; the model had some, and still failed. It suggests instead that the attack flows it was trained to detect (scan probes, flood packets) occupy much of the same region of feature space as this category of legitimate traffic, and that **packet/byte/timing features alone may be structurally insufficient to separate "small benign connection" from "small malicious connection,"** a limitation that would likely require additional signal (e.g., destination-port context, payload inspection, or connection history) to resolve.

### 6.5 An additional held-out test: a richer scan type

As a further check on generalization, an `nmap -A -T4` scan (which adds OS detection, service-version detection, and script scanning on top of a basic port scan) was captured and tested, despite none of the training scan sessions using the `-A` flag.

**Result: 99.6% recall (1,116 of 1,120 flows flagged).**

This is a positive generalization result, consistent with Section 6.3's finding for `scan` and `flood`: the model generalizes well across variations *within* a family that share a common underlying shape (here, many short connections across many destination ports), even when the exact tool invocation differs from anything seen in training.

---

## 7. Live Deployment

### 7.1 System design

A detection loop (`watch_and_score.py`) was built to score traffic continuously rather than from a static file:

```
tcpdump (rotating capture, every 30s)
        -> watcher polls directory for finished pcaps
        -> NFStream extracts flows
        -> Random Forest scores each flow
        -> flagged flows appended to an alert log (CSV), with timestamp and source pcap
```

Captures rotate on a fixed interval using `tcpdump -G 30`; the watcher only processes a file once it has stopped changing for several seconds (to avoid reading a file mid-write), and a file that fails to parse is moved to a separate folder rather than retried indefinitely. The design favours simplicity and auditability (every processed pcap is retained) over minimal latency, which is an appropriate trade-off for an IDS demonstration but would need revisiting for lower-latency production use.

### 7.2 Debugging notes

Two non-trivial issues were encountered and resolved during deployment, both of which are informative beyond this specific project:

- **Output buffering caused apparently "truncated" capture files.** During quiet periods with little traffic, `tcpdump` buffered its output in memory rather than flushing it to disk before the next file rotation, producing zero-byte files that the extractor could not read. This was resolved by adding the `-U` flag, which forces a flush after every packet, a necessary option whenever `tcpdump` output is consumed by another process shortly after being written.
- **The operator's own management traffic was initially flagged as an attack.** An early test run, before an IP-based capture filter was applied, showed a 100% false-alarm rate — caused entirely by the SSH session used to monitor the system itself being captured and scored. This was fixed by excluding the management host's IP address from the capture filter, but it is also a direct, live confirmation of the SSH-concurrency false-alarm pattern already identified in Section 6.4: short, bursty SSH connections are difficult for this feature set to distinguish from malicious traffic, regardless of whether they originate from an attacker or from the system's own operator.

### 7.3 Live detection result

With the system running and the management-traffic filter in place, a real `nmap -sS` scan was launched from the attacker VM. The corresponding 30-second capture window contained 2,008 flows, of which **2,000 (99.6%) were correctly flagged, each at maximum confidence (score 1.0).** The flagged entries in the alert log showed the attacker's single source IP and port contacting the victim across dozens of scattered destination ports, the expected signature of a SYN scan, confirming that the full pipeline — capture, extraction, scoring, and logging — functions correctly end-to-end against freshly generated, previously unseen traffic.

### 7.4 A new finding, visible only in live testing

One flagged entry in the alert log corresponded to `192.168.56.102:68 -> 192.168.56.100:67` over UDP, with a score of 0.72: a DHCP lease renewal, entirely benign housekeeping traffic generated automatically by the victim machine's own network stack. This traffic category had no equivalent anywhere in the lab's `normal-*` training sessions, which captured only TCP application traffic (HTTP, SSH, SCP). The model had never seen a legitimate low-packet UDP control-plane flow and defaulted to classifying it as an attack.

This finding is significant beyond the project's immediate dataset: **it demonstrates that live deployment can surface training-data gaps that a thorough offline evaluation, however carefully designed, cannot reveal on its own**, simply because offline evaluation can only test against the categories of traffic someone thought to capture in the first place.

---

## 8. Limitations

- **The lab is a simplified, low-noise environment.** With only one source IP for normal traffic and one for attacks, and no competing background traffic, several results (particularly the 100% recall on `scan` and `flood` families) are likely optimistic relative to a real, busier network, for the same underlying reason the CIC-IDS2017 random split was optimistic: the evaluation does not resemble a harder, more realistic deployment condition.
- **The brute-force class is very small** (42 flows across two sessions), limited both by how few distinct flows SSH authentication failures produce under NFStream's flow aggregation and by the target's own connection rate-limiting cutting one capture short. Its reported numbers should be treated as a demonstration rather than a reliable estimate.
- **ICMP traffic could not be evaluated** as a distinct class, since NFStream aggregates all ICMP packets between a host pair into a single flow regardless of packet count, collapsing both a benign ping session and an ICMP flood into one row each.
- **Normal training data was limited in protocol variety.** As demonstrated directly by the DHCP false positive in Section 7.4, the training data's normal traffic consisted entirely of TCP application protocols and omitted DHCP, ARP, NTP, and other UDP control-plane traffic that any real network would continuously generate.
- **The `httpdos` recall figures mask substantial internal variation**; the aggregate family-level number (9.6%) is the average of a 95% detection rate on one sub-type and under 3% on another, and reporting only the aggregate would be actively misleading.
- **Several explanatory claims in this report are hypotheses, not independently verified facts** (for example, why gradient boosting generalized worse than Random Forest, or the precise reason CIC-IDS2017's own packet-length values do not match a simple payload-only or header-inclusive definition). These are flagged as hypotheses where they occur and would require further, targeted experiments to confirm.
- **This project used a single random seed** for most experiments; results could shift somewhat with a different seed, particularly for the smaller classes (brute, httpdos sub-types).
- **CIC-IDS2017 itself is dated** (collected in 2017) and reflects one specific simulated network; its relevance to present-day traffic and attack techniques is inherently limited, which was itself part of the motivation to build a self-collected alternative.

---

## 9. Conclusion

This project set out to learn the machine learning workflow for intrusion detection with no prior background, and arrives at a set of findings that are, in a sense, more valuable than a single high accuracy number would have been. Across two independent datasets, two different flow-extraction tools, four model/configuration variants, and both offline and live evaluation, the same underlying lesson reappeared consistently: **a model's apparent performance is a property of how its evaluation was constructed, not purely of the model itself.** A random train/test split, a feature set computed by a different tool than the one used in deployment, or a training set that happens not to cover a particular traffic shape, will each independently produce results that look very different from how the system behaves in practice, often by tens of percentage points of recall or by producing entirely new categories of error.

The specific technical lessons learned include: the mechanics and dangers of data leakage through naive splitting; the importance of evaluating precision and recall rather than accuracy on imbalanced data; the fact that neither a more powerful algorithm nor an unsupervised anomaly-detection approach can substitute for representative training data; and the concrete, measurable difference between a flow-extraction tool's output and the dataset it is meant to approximate. The project's final live-detection result — correctly identifying a real port scan while also surfacing a genuinely new blind spot (DHCP traffic) that no amount of offline analysis of the existing data could have found — is, in the author's view, the clearest demonstration that an IDS's quality cannot be fully assessed except by actually running it against real traffic.

### Future work

- Expand the lab's normal-traffic collection to include DHCP, ARP, and NTP background traffic, retrain, and verify whether the DHCP false positive is resolved.
- Capture additional `httpdos` sub-types and additional `ApacheBench`-style sessions to test whether broader within-family coverage improves recall on that family.
- Extend the brute-force sample with longer, deliberately unthrottled capture sessions for a less noisy estimate.
- Investigate features beyond packet/byte/timing statistics (for example, service/port context or limited payload inspection) as a potential way to distinguish small benign connections from small malicious ones, the specific limitation identified in Section 6.4.
- Extend the live system toward a measured-latency, lower-rotation-interval configuration, and consider a cautious, human-approved blocking (IPS) step as a further extension once the detector's false-positive behavior is better characterized.

---

## Appendix: Tools and Technologies

Python, pandas, scikit-learn (Random Forest, Gradient Boosting, Isolation Forest), NFStream, tcpdump, Oracle VirtualBox, Kali Linux, Ubuntu Server, Jupyter notebooks.

## Appendix: Repository Structure

This project's code and data are organized across two repositories:

1. **CIC-IDS2017 evaluation** — dataset loading and cleaning, the three-way split methodology, the gradient-boosting and Isolation Forest comparisons, and the feature-compatibility analysis described in Section 4.
2. **Self-collected lab dataset and live system** — the lab-data training notebook, the capture and extraction scripts, the final trained model, and the live detection loop (`watch_and_score.py`) described in Section 7.
