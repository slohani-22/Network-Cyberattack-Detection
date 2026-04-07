# Hybrid Cyberattack Detection System

A three-layer hybrid pipeline for detecting cyberattacks in network traffic, combining rule-based detection, anomaly analysis, and GPT-3.5 LLM classification with ground truth evaluation.

Built at **Florida International University** — EEL 6803: Network Forensics

---

## Overview

Traditional intrusion detection systems rely on static rules or statistical thresholds, each with known blind spots. This project implements a hybrid approach that stacks three independent detection methods and fuses their outputs into a single threat label (`Low`, `Medium`, `High`), then evaluates each method in isolation against ground truth to quantify where the hybrid improves over any single layer.

The dataset is fully synthetic — 1,000 labeled network flows generated with a controlled 20/80 attack-to-benign ratio — making results reproducible without access to sensitive real-world traffic captures.

---

## Pipeline Architecture

```
traffic.csv (1,000 labeled flows)
        |
        v
┌───────────────────┐     ┌───────────────────┐     ┌───────────────────┐
│   Rule-Based      │     │  Anomaly-Based    │     │   LLM (GPT-3.5)   │
│                   │     │                   │     │                   │
│ - Known malicious │     │ - Packet size     │     │ - Per-row prompt  │
│   IPs             │     │   > 1000 bytes    │     │ - Returns JSON:   │
│ - Suspicious      │     │ - Rare protocols  │     │   probability +   │
│   ports 4444/5555 │     │   (SMB, ICMP)     │     │   attack type     │
│ - C2/phishing     │     │                   │     │                   │
│   keywords        │     │                   │     │                   │
└────────┬──────────┘     └────────┬──────────┘     └────────┬──────────┘
         │  flag (0/1)             │  flag (0/1)             │  prob (0–100%)
         └─────────────────────────┴─────────────────────────┘
                                   |
                            Score = Rule + Anomaly
                                   |
                         ┌─────────▼──────────┐
                         │   Final Label Logic │
                         │                    │
                         │  score >= 2        │
                         │  OR prob >= 70%    │──► High
                         │                    │
                         │  score == 1        │
                         │  OR 40% <= prob    │──► Medium
                         │         < 70%      │
                         │                    │
                         │  otherwise         │──► Low
                         └────────────────────┘
                                   |
                            results.csv + evaluation table
```

---

## File Structure

```
NetworkForensics/
├── gen.py            # Synthetic dataset generator
├── script.py         # Three-layer detection pipeline
├── traffic.csv       # Generated input (1,000 labeled flows)
├── results.csv       # Pipeline output with detection columns
└── requirements.txt  # Pinned dependencies
```

### `gen.py` — Data Generation

Generates `traffic.csv` with 1,000 synthetic network flows:

- **80% benign**: private source/destination IPs, benign keywords (`connect`, `ack`, `handshake`)
- **20% attack**: known C2 IPs, malicious keywords (`C2`, `Upload`, `cleanup`, `delete`, `phishing`), suspicious ports
- Each row includes a `Ground_Truth` column (0 = benign, 1 = attack) for downstream evaluation

### `script.py` — Detection Pipeline

Runs all three detection layers on every row in `traffic.csv` and writes `results.csv`. Output columns appended:

| Column | Description |
|---|---|
| `Rule` | 1 if rule-based layer flagged the row |
| `Anomaly` | 1 if anomaly layer flagged the row |
| `Score` | Sum of Rule + Anomaly (0–2) |
| `LLM_Probability` | GPT-3.5 estimated attack probability (e.g. `75%`) |
| `LLM_Type` | GPT-3.5 inferred attack type (e.g. `C2 Communication`) |
| `Final_Label` | Hybrid classification: `Low`, `Medium`, or `High` |

---

## Setup & Installation

**Requirements:** Python 3.8+

```bash
# Clone the repository
git clone https://github.com/your-username/NetworkForensics.git
cd NetworkForensics

# Install dependencies
pip install -r requirements.txt
```

**Set your OpenAI API key** (required only if `RUN_LLM = True`):

```bash
# macOS / Linux
export OPENAI_API_KEY="sk-..."

# Windows (Command Prompt)
set OPENAI_API_KEY=sk-...

# Windows (PowerShell)
$env:OPENAI_API_KEY="sk-..."
```

Get an API key at [platform.openai.com/api-keys](https://platform.openai.com/api-keys).

---

## How to Run

### Step 1 — Generate the dataset

```bash
python gen.py
```

Outputs `traffic.csv` (1,000 rows with `Ground_Truth` labels).

### Step 2 — Run the detection pipeline

```bash
python script.py
```

Outputs `results.csv` and prints a per-method evaluation table to stdout.

### Cost-Controlled Testing (no API calls)

To run the rule-based and anomaly layers without spending API credits, set the flag at the top of `script.py`:

```python
RUN_LLM = False   # LLM columns will be 0 / "Skipped"; evaluation still runs
```

---

## Sample Results

### Output (`results.csv` — first 5 rows)

| Timestamp | Source IP | Destination IP | Protocol | Port | Packet Size | Info | Rule | Anomaly | Score | LLM_Probability | LLM_Type | Final_Label |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2025-04-17 00:00:00 | 192.168.1.93 | 192.168.1.16 | SSH | 180 | 702 | query initiated | 0 | 0 | 0 | 75% | Brute Force SSH | High |
| 2025-04-17 00:00:01 | 192.168.1.69 | 192.168.1.44 | SMB | 255 | 1061 | response initiated | 0 | 1 | 1 | 80% | Lateral Movement | High |
| 2025-04-17 00:00:09 | 192.168.1.58 | 192.168.1.96 | FTP | 488 | 1130 | ack initiated | 0 | 1 | 1 | 25% | Data Exfiltration | Medium |
| 2025-04-17 00:00:24 | 192.168.1.13 | 172.217.5.110 | HTTP | 355 | 1036 | cleanup initiated | 1 | 1 | 2 | 30% | C2 Communication | High |
| 2025-04-17 00:00:27 | 192.168.1.22 | 192.168.1.55 | DNS | 517 | 945 | query initiated | 0 | 0 | 0 | 5% | DNS Tunneling | Low |

### Evaluation Table (printed after each run)

```
=====================================================
Detection Method Comparison
=====================================================
Method          Accuracy  Precision     Recall         F1
-----------------------------------------------------
Rule-Based         0.XXX      0.XXX      0.XXX      0.XXX
Anomaly-Based      0.XXX      0.XXX      0.XXX      0.XXX
LLM-Only           0.XXX      0.XXX      0.XXX      0.XXX
Hybrid             0.XXX      0.XXX      0.XXX      0.XXX
=====================================================
```

*Actual values vary per dataset generation run due to randomized traffic synthesis.*

---

## Requirements

```
openai==1.75.0
pandas==2.2.3
scikit-learn==1.6.1
```

---

## Security Notes

- **API key**: loaded from the `OPENAI_API_KEY` environment variable — never hardcoded in source
- **LLM response parsing**: uses `json.loads()` — not `eval()` — to safely parse GPT output and prevent arbitrary code execution
- **Synthetic data only**: no real network captures, PCAPs, or personally identifiable traffic are used or required

---

## Authors

- Hamzah Masri
- Sanskar Lohani
- Alexander Barrios
- Aditya Bikkasani
- Dr. Gustavo Chaparro (Instructor)

Florida International University — EEL 6803: Network Forensics
