<div align="center">

# Counting Flows, Not Transitions

### A forecastability audit of kill-chain stage prediction  
### and the real-time streaming intrusion-detection pipeline that led to it

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://python.org)
[![Apache Kafka](https://img.shields.io/badge/Apache%20Kafka-7.6.1-231F20?logo=apachekafka&logoColor=white)](https://kafka.apache.org)
[![XGBoost](https://img.shields.io/badge/XGBoost-Classifier-FF6600?logo=xgboost&logoColor=white)](https://xgboost.readthedocs.io)
[![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docker.com)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit%20Cloud-FF4B4B?logo=streamlit&logoColor=white)](https://network-intrusion-forecasting.streamlit.app)

**DSN4091 Capstone · VIT Bhopal University**

[**🌐 Live Dashboard**](https://network-intrusion-forecasting.streamlit.app) · [**📄 Research Findings**](https://network-intrusion-forecasting.streamlit.app/Findings) · [**▶️ Run the Audit Live**](https://network-intrusion-forecasting.streamlit.app/Run)

</div>

---

## 📋 Table of Contents

1. [The Research Question](#1-the-research-question)
2. [What We Found (TL;DR)](#2-what-we-found-tldr)
3. [System Architecture](#3-system-architecture)
4. [The 3-Stage ML Pipeline](#4-the-3-stage-ml-pipeline)
5. [Datasets](#5-datasets)
6. [Core Research Contributions](#6-core-research-contributions)
7. [Key Results](#7-key-results)
8. [Repository Structure](#8-repository-structure)
9. [Quick Start](#9-quick-start)
10. [Running the Full Live Pipeline](#10-running-the-full-live-pipeline)
11. [The Audit Tool](#11-the-audit-tool)
12. [Limitations & Honest Framing](#12-limitations--honest-framing)
13. [References](#13-references)

---

## 1. The Research Question

Published cybersecurity papers regularly claim their AI models can predict an attacker's next **Kill-Chain stage** with 90–99% accuracy. We asked a simple but dangerous question:

> **Are these models actually intelligent, or are they measuring the predictability of the data rather than the skill of the AI?**

We built a fully functioning, enterprise-grade real-time streaming intrusion-detection pipeline — and then turned our mathematical audit tools on the public benchmarks used by the industry. What we found was alarming.

---

## 2. What We Found (TL;DR)

| Claim in Literature | What We Proved |
|---|---|
| HMM/neural forecasters achieve 95–99% stage accuracy | A **1-line Python script** (`next = current + 1`) ties complex AI on the same data |
| High accuracy = intelligent model | On DAPT2020, Shannon Entropy = **0.000 bits**. The data has zero uncertainty. |
| Reported accuracy is fair | Scoring on *every flow* rewards a model that never predicts change. Score only at *stage transitions* and the same model drops to **0/11**. |
| Random 80/20 splits are fine | Random splits cause **temporal data leakage** — models see future attacks during training. |

---

## 3. System Architecture

```
CIC-IDS2017         Kafka           ┌─────── Scoring Service ────────┐        
 2.5M flows    39,000 msg/s         │                                │        
     │               │             │  A. Detect    B. Classify      │        
     ▼               ▼             │  Isolation    XGBoost          │        
 producer.py ──► network-flow-data ─►  Forest   +  abstain τ=0.999  │        
                   (Kafka topic)   │  922 flagged   459 named        │   C. Forecast
                                   │                                 ├──► HMM next-stage
                                   └─────────────────────────────────┘   459 forecasts
                                            │
                                            ▼
                                    Kafka: verdicts
                                    forecasts.jsonl
                                            │
                                            ▼
                                    Streamlit Dashboard
                                    (live alerts + response)

── Research Layer ──────────────────────────────────────────────────────────────
  forecastability.py    reality_check.py     robustness_ci.py
  (Shannon Entropy,     (7-point audit,      (block-bootstrap CI,
   Fano bound,          veto rate,           transfer AUROC 0.59–0.68)
   trivial baselines)   false alarms/hr)
```

The pipeline is **fully decoupled via Apache Kafka (KRaft mode, no ZooKeeper)**. The producer and consumer run as independent services — a spike in network traffic queues safely in Kafka without crashing the ML engine.

---

## 4. The 3-Stage ML Pipeline

### Stage A — Isolation Forest (Anomaly Detector)

The "Bouncer." Trained **only on normal traffic** from Monday–Wednesday. It doesn't know what a hacker looks like — it only knows what normal looks like.

```python
# Threshold chosen on VAL (Thursday), not test — no leakage
anom_score = -iso.decision_function(Xa)
is_anomaly = anom_score >= threshold   # tau chosen at τ = DEFAULT_TAU
```

| Metric | Result |
|---|---|
| Detection Recall (all attacks) | **99.2%** |
| False-alarm rate on benign | 31.0% |
| Botnet recall | **9%** ← statistically near-identical to benign |

> **Finding:** Blend-in attacks (Botnet C2) evade unsupervised detection because their statistical fingerprint — median duration 76,684 µs vs 66,331 µs for benign, bytes/s 4,392 vs 4,483 — is within 15% of normal traffic. This **justifies the two-stage design**.

---

### Stage B — XGBoost Classifier + Abstention (The Interrogator)

Only runs on flows flagged by Stage A. But here is the critical innovation:

**The Veto Problem.** A standard closed-set classifier, when shown a never-before-seen attack (like Friday's Portscan, which was absent from training), will confidently mislabel it as "Benign" — *vetoing* the correct alarm from Stage A. On our data, standard XGBoost vetoed **70.9%** of the Isolation Forest's correct Portscan alarms.

**The Fix — Open-Set Abstention (`τ = 0.999`):**

```python
# Instead of model.predict() which forces an answer:
P = xgb.predict_proba(Xc)          # get probability scores
confs = P.max(axis=1)              # highest confidence per row
names = [UNKNOWN_ATTACK if confs[k] < tau else names[k]
         for k in range(len(names))]   # refuse to guess if unsure
```

If XGBoost is not **99.9% confident**, it outputs `UNKNOWN_ATTACK` instead of guessing. This converts a closed-set classifier into an **open-set recognizer**.

| Pipeline Configuration | Recall | False-alarm Rate | Alerts/day |
|---|---|---|---|
| Earlier version (leaky random split) | 99.2% | 0.0015% | 4 |
| Detector only | 99.2% | 31.0% | 84,510 |
| Detector + Classifier (no abstain) | 92.7% | 0.0007% | 2 |
| **Detector + Classifier + Abstain τ=0.999** | **97.4%** | **0.130%** | **354** |

> **Per-class results on zero-day test (Friday):**
> - DDoS (95,144 flows): 100% recall, 99.4% precision
> - Port scan (1,683 flows): 97.1% recall, 28.2% precision  
> - Botnet (736 flows): 9.0% recall ← documented limitation, not hidden

---

### Stage C — Hidden Markov Model (The Forecaster)

Maps attack classifications → Kill-Chain stages → next-stage forecast.

**Kill-Chain Stage Mapping:**

| Attack Type | Kill-Chain Stage |
|---|---|
| Benign | `NONE` |
| Portscan | `RECON` |
| FTP/SSH-Patator, Web Attacks, Heartbleed | `INITIAL_COMPROMISE` |
| Infiltration, Botnet | `LATERAL_MOVEMENT` |
| DDoS, DoS Hulk/GoldenEye/Slowloris | `EXFILTRATION` |

**Transition Forecasts (with Bayesian prior λ=15):**
- `RECON → INITIAL_COMPROMISE`: 70%
- `INITIAL_COMPROMISE → LATERAL_MOVEMENT`: 68%
- `LATERAL_MOVEMENT → EXFILTRATION`: 70%

> **Why the hand-written prior?** CIC-IDS2017 is one-attack-per-day, so only ~2 real multi-stage transitions exist in training. Without the Bayesian prior, the HMM becomes "lazy" — it learns to always predict "stay in current stage" (0.0% accuracy at actual transitions).

---

## 5. Datasets

| Dataset | Size on Disk | Flows / Episodes | Used For |
|---|---|---|---|
| **CIC-IDS2017** (Engelen 2021 corrected) | 241 MB (Parquet) | ~2.5M flows | Train/test the full pipeline |
| **DAPT2020** (Myneni 2020) | — | 22,968 steps, 11 real stage changes | Kill-chain forecastability audit |
| **Ghafir et al. APT alerts** | 280 KB | 2,286 stage changes | Replicate & challenge published HMM |
| **Unraveled** (Myneni 2023) | 22 GB raw → 476 KB clean | 97,243 flows | 6-week APT window analysis |

**Temporal split (no data leakage):**
```
Monday–Wednesday  → TRAIN   (1,135,660 flows)
Thursday          → VAL     (  281,439 flows)  ← threshold selection only
Friday            → TEST    (  370,259 flows)  ← zero-day: DDoS, Botnet, Portscan
```

> Zero-day confirmed: train/test feature-vector hash overlap is **0.06%** (audit script: `evaluation/audit.py`). No port/IP/flow-id metadata columns — the D'hooge 2022 shortcut trap is explicitly avoided.

---

## 6. Core Research Contributions

### 6.1 The Shannon Entropy Diagnostic

We wrote `research/forecastability.py` to calculate the **Conditional Shannon Entropy** of attacker stage sequences:

$$H(next \mid current) = -\sum_{a} P(a) \sum_{b} P(b \mid a) \log_2 P(b \mid a)$$

We then apply **Fano's Inequality** to compute the theoretical maximum accuracy any model can possibly achieve:

$$h(\pi_e) + (1 - \pi_e)\log_2(n-1) \geq H$$

| Dataset | Stage Changes | Distinct Paths | Entropy (bits) | Fano Ceiling |
|---|---|---|---|---|
| Synthetic episodes (our 1st evaluation) | 511 | 6 | 0.974 | 74.7% |
| CIC-IDS2017 weekly schedule | 5 | 5 | 0.400 | 80.0% |
| **DAPT2020 (stage changes only)** | **11** | **3** | **0.000** | **100%** |
| Ghafir et al. published dataset | 2,286 | 13 | 0.679 | 76.0% |
| Unraveled APT, 1-hour windows | 29 | 8 | 0.822 | 75.9% |

**DAPT2020 has 0.000 bits of entropy.** The attackers follow a perfectly scripted textbook path with zero deviation. This means that the theoretical ceiling for any model is trivially achievable by a 1-line script.

---

### 6.2 The Counting Unit Flaw

The industry evaluates forecasters on **every single network flow**. This is mathematically broken:

```
Total steps:         22,968
Real stage changes:      11  (0.05% of data)

A model that always predicts "stay in current stage":
  - Score on every flow:    22,957/22,968 = 99.95% ✓ (published)
  - Score at stage changes:      0/11     =  0.00% ✗ (the truth)
```

**DAPT2020 — Leave-One-Attacker-Out Results:**

| Forecaster | Every Flow | At the 11 Stage Changes | 95% CI |
|---|---|---|---|
| Persistence (next = current) | >99% | **0 of 11** | 0–28% |
| Markov, fitted on every flow | >99% | **0 of 11** | 0–28% |
| HMM recipe, refitted on every flow | >99% | **0 of 11** | 0–28% |
| Markov, fitted on stage changes | <1% | **11 of 11** | 72–100% |
| `advance_one` (1-line script) | <1% | **11 of 11** | 72–100% |
| **Deployed HMM (hand-written prior)** | **<1%** | **11 of 11** | **72–100%** |

> The complex HMM ties our 1-line Python rule on the same data. **The AI is not learning; it is memorizing a straight line.**

---

### 6.3 The Reality Check (7-Point Audit Tool)

`research/reality_check.py` is a model-agnostic audit tool that any researcher can use. It runs 7 checks:

| Check | CIC-IDS2017 | DAPT2020 | What it tests |
|---|---|---|---|
| 1. Headline vs. per-class accuracy | ⚠️ WARN | ❌ FAIL | Simpson's Paradox masking |
| 2. False alerts per hour | ⚠️ WARN | ❌ FAIL | Alert fatigue viability |
| 3. Seen vs. unseen attack types | ℹ️ INFO | ℹ️ INFO | Zero-day generalization |
| 4. Classifier veto of detector | ⚠️ WARN | ❌ FAIL | Closed-set override problem |
| 5. Ranking quality (AUROC) per type | ⚠️ WARN | ❌ FAIL | Discrimination, not just accuracy |
| 6. Identical rows (train/test) | ✅ PASS | — | Data leakage |
| 7. Can stage data test forecasting? | ❌ FAIL | ❌ FAIL | Forecastability precondition |

---

### 6.4 Transfer & Robustness

We tested whether models trained on CIC-IDS2017 generalize to a second, independent network (DAPT2020). The AUROC scores tell the real story:

| Experiment | Recall | Precision | AUROC |
|---|---|---|---|
| E1: Deployed as-is | 94.1% | 20.7% | 0.676 (0.568–0.718) |
| E2: Retrained on shared features | 63.9% | 26.2% | 0.642 ± 0.015 |
| E3: Detector refitted on local normal | 33.8% | 7.8% | **0.600 ± 0.010** |

> All AUROCs are computed with **block-bootstrapped 95% confidence intervals** (`research/robustness_ci.py`) to prevent overconfident point-estimate reporting. An AUROC of 0.59–0.68 is barely better than random chance (0.50).

---

## 7. Key Results

> **The headline number is not the story. Read the per-class breakdown.**

```
Pipeline (Detector + Classifier + Abstain τ=0.999) on Friday's zero-day test:

  Overall:   Recall 97.4%  |  False-alarm 0.130%  |  Alerts/day: 354

  Per class (zero-day, never seen in training):
  ┌─────────────────────────┬──────────┬───────────┬─────────┐
  │ Attack                  │ Recall   │ Precision │ AUROC   │
  ├─────────────────────────┼──────────┼───────────┼─────────┤
  │ DDoS        (95,144 fl) │ 100%     │ 99.4%     │ 0.913   │
  │ Port scan    (1,683 fl) │ 97.1%    │ 28.2%     │ 0.804   │
  │ Botnet         (736 fl) │ 9.0%     │ 0%        │ 0.553   │  ← documented
  └─────────────────────────┴──────────┴───────────┴─────────┘

  Correctness gate: 5,000/5,000 (100%) match between offline models and
  live streaming pipeline — anti-hallucination verified.

  Kafka throughput: 39,000 messages/second
  End-to-end latency: sub-second per batch
```

---

## 8. Repository Structure

```
network-intrusion-forecasting/
│
├── webapp/                     # Streamlit web application
│   ├── Home.py                 # Landing page + evidence table
│   ├── pages/
│   │   ├── 1_System.py         # Animated pipeline diagram
│   │   ├── 2_Findings.py       # Full results tables + figures
│   │   ├── 3_Run.py            # Live audit execution
│   │   ├── 4_Method.py         # Methodology explainer
│   │   └── 5_Limitations.py    # Corrections log + honest framing
│   ├── _paper.py               # Single source of truth for all numbers
│   ├── _theme.py               # UI components
│   └── requirements.txt        # Streamlit Cloud dependencies
│
├── streaming/                  # Live Kafka pipeline
│   ├── producer.py             # Replay producer (39k msg/s)
│   ├── pipeline_consumer.py    # Stage A+B+C scoring service
│   ├── stream_pipeline.py      # Streamlined pipeline variant
│   ├── correctness_gate.py     # Offline vs. streaming match verification
│   ├── make_forecasts.py       # Batch forecast generator
│   ├── dashboard.py            # Streamlit live dashboard
│   └── docker-compose.yml      # Kafka KRaft single-broker
│
├── research/                   # Every number in the paper
│   ├── forecastability.py      # Shannon entropy + Fano bound + baselines
│   ├── reality_check.py        # 7-point model audit tool
│   ├── ghafir_audit.py         # Replicate & challenge Ghafir et al. 2019
│   ├── temporal_pipeline.py    # Temporal XGBoost + tau calibration
│   ├── dapt_markov_changes.py  # DAPT2020 leave-one-attacker-out
│   ├── unraveled_extract.py    # 22GB → 476KB streaming extractor
│   ├── unraveled_audit.py      # Window-size sensitivity analysis
│   ├── robustness_ci.py        # Block-bootstrap transfer AUROC CIs
│   ├── forecast_eval.py        # n-step-ahead forecast evaluation
│   ├── drift_monitor.py        # Evidently drift + MLflow registry
│   └── make_paper_assets.py    # Figure generation
│
├── scripts/                    # Training pipeline
│   ├── build_dataset_real.py   # Temporal split + kill-chain labeling
│   ├── anomaly_detect.py       # Stage A: IsolationForest training
│   ├── classify.py             # Stage B: XGBoost training
│   └── forecast_hmm.py         # Stage C: HMM training
│
├── evaluation/
│   ├── evaluate.py             # Full evaluation suite
│   └── audit.py                # Leakage + metadata audit
│
├── artifacts/
│   ├── models/                 # Frozen trained models
│   │   ├── isoforest.joblib
│   │   ├── xgb_temporal.json
│   │   ├── hmm_forecaster.npz
│   │   └── *.json              # Feature specs & configs
│   └── rc_dapt_stages.csv      # Pre-computed DAPT stage sequences
│
├── config/
│   └── attack_schedule.yaml    # Kill-chain stage mapping
│
├── data/processed/             # Not committed (too large)
│   ├── train.parquet           # 150MB — Mon–Wed flows
│   ├── val.parquet             # 39MB  — Thursday flows
│   └── test.parquet            # 52MB  — Friday zero-day flows
│
└── requirements.txt            # Full local dependencies
```

---

## 9. Quick Start

### Prerequisites
- Python 3.11 or 3.12
- Docker Desktop (for Kafka)
- ~5 GB free disk space (for datasets)

### Install & Run Website Only (no Kafka needed)

```bash
git clone https://github.com/anvitvermaa/Network-Intrusion-Forecasting.git
cd Network-Intrusion-Forecasting

python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r webapp/requirements.txt

streamlit run webapp/Home.py
```

The website opens at `http://localhost:8501`. All research audit checks on the **Run** page run live in the browser.

---

## 10. Running the Full Live Pipeline

You need 4 terminal windows. In **every terminal**, activate the environment first:

```bash
cd ~/network-intrusion-forecasting && source .venv/bin/activate
```

**Terminal 1 — Start Kafka (the conveyor belt):**
```bash
cd streaming
docker compose up -d
# Wait 10 seconds for Kafka to fully initialize
```

**Terminal 2 — Start the Streamlit dashboard:**
```bash
streamlit run webapp/Home.py
# Browser opens at http://localhost:8501
```

**Terminal 3 — Start the ML consumer (the AI engine):**
```bash
python streaming/pipeline_consumer.py --count 60000
# Output: "[consumer] processing up to 60000 records (batch=100)..."
# It will pause waiting for data — that's correct
```

**Terminal 4 — Start the producer (the data feed):**
```bash
python streaming/producer.py --split test --rate 2000 --limit 60000
# The moment this runs, Terminal 3 lights up with scored predictions
```

Go to the browser → **System** page → toggle **"Follow the run live"** to see the animated diagram update in real-time.

**When done, shut down cleanly:**
```bash
# Ctrl+C in Terminal 2 (Streamlit)
cd streaming && docker compose down   # Terminal 1
```

---

## 11. The Audit Tool

`research/reality_check.py` is the open-source contribution of this project. It is **model-agnostic** — any researcher can use it to audit their own IDS results.

```bash
# Audit CIC-IDS2017 pipeline results
python research/reality_check.py --dataset friday

# Audit DAPT2020 stage forecasting
python research/reality_check.py --dataset dapt

# Run via the live Streamlit dashboard (no setup needed)
# → Go to the Run page and click "Run all"
```

The tool runs 7 checks and outputs `PASS`, `WARN`, `FAIL`, or `INFO` for each, with exact numbers and citations.

---

## 12. Limitations & Honest Framing

We document all limitations explicitly. **Two evaluation errors in our own first results were caught by our audit tools** — both are logged on the Limitations page of the website.

| Limitation | Impact | Status |
|---|---|---|
| No PCAP timestamps → no time-to-breach prediction | Cannot forecast "attack in N minutes" | Future work |
| CIC-IDS2017 has only ~2 real multi-stage transitions | HMM relies heavily on Bayesian prior | Documented |
| Simulated (not live) Zeek tap | Lab validation, not production deployment | Explicitly stated |
| Transfer AUROC 0.59–0.68 | Models degrade on a second network | Reported with CIs |
| Botnet recall 9% | Blend-in attacks evade unsupervised detection | Per-class reported |
| Earlier evaluation used leaky random split | We caught and corrected this ourselves | Corrections log |

> **We do not claim "99% accuracy."** The honest headline is: **97.4% recall, 0.130% false-alarm rate, with Botnet recall documented at 9% and transfer AUROC barely above chance.**

---

## 13. References

**The 11 papers directly audited in this project:**

| Paper | Claim | Our Finding |
|---|---|---|
| Ghafir et al. (IEEE Access 2019) | HMM predicts next APT stage | Data is synthetic, forward-only; lookup table ties HMM |
| Dehghan et al. ProAPT (2022) | DAPT2020 forecasting accuracy | Counting every flow; 0/11 at real transitions |
| Chadza et al. (PST 2019) | Next HMM state prediction | Lab data, no trivial baseline reported |
| Chadza et al. (FGCS 2020) | DARPA 2000 forecasting | Single scenario, no entropy check |
| Dass et al. (COMPSAC 2021) | Next attack in path | Hand-set simulation, scripted paths |
| Dalal et al. (J. Cloud Comput. 2023) | MSCAD classification | Random 70/30 split (temporal leakage) |
| Shen et al. (CCS 2018) | Next security event | Commercial IPS, real data, trivial baseline present ✓ |
| Bălălău & Nadeem (preprint 2024) | Next attacker action | SOC alerts, real data, trivial baseline present ✓ |
| Friji et al. (preprint 2024) | Attack stage on ToN_IoT | Lab data, no forecastability check |
| Zhu et al. (preprint 2024) | Next attack events | DARPA TC + CTI, lab setting |
| Wang & Stadler (preprint 2025) | Online attack stage | AIT + MSCAD + CIC-IDS2017, no entropy audit |

**Datasets:**
- Engelen et al. (2021). *Troubleshooting an Intrusion Detection Dataset: The CICIDS2017 Case Study*. IEEE S&P Workshops.
- Myneni et al. (2020). *DAPT 2020 – Constructing a Benchmark Dataset for Advanced Persistent Threats*. KDD Workshop.
- Myneni et al. (2023). *Unraveled: Cloud-Based APT Emulation and Network Traffic Dataset*. ACM CCSW.

---

<div align="center">

**DSN4091 Capstone · VIT Bhopal University · 2026**

*"Public benchmarks cannot currently tell a good stage forecaster from a one-line rule.*  
*Before reporting forecasting accuracy: report trivial baselines, count at stage changes,*  
*and check how predictable the data is."*

</div>
