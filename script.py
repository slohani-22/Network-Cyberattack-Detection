import os
import json
import pandas as pd
import openai
import time
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

# Configuration
openai.api_key = os.getenv("OPENAI_API_KEY")
model = "gpt-3.5-turbo"
input_file = "traffic.csv"
output_file = "results.csv"
RUN_LLM = True  # Set to False to skip GPT calls (no API cost, LLM columns will be 0/"Skipped")

# Variables
keywords = ["C2", "Upload", "cleanup", "delete", "phishing"]
ports = [4444, 5555]
ips = ["198.51.100.25", "203.0.113.45", "172.217.5.110"]
MAX_SIZE = 1000
RARE_PROTOCOLS = ["SMB", "ICMP"]

# Load Traffic Data
df = pd.read_csv(input_file)

# Rule Detection
def rule(row):
    info = str(row.get("Info", "")).lower()
    if any(k.lower() in info for k in keywords):
        return 1
    if row.get("Destination IP") in ips:
        return 1
    if row.get("Port") in ports:
        return 1
    return 0

# Anomaly Detection
def anomaly(row):
    if row.get("Packet Size", 0) > MAX_SIZE:
        return 1
    if row.get("Protocol") in RARE_PROTOCOLS:
        return 1
    return 0

# LLM Prompt
system_msg = (
    "You are a cybersecurity network forensics analyst. Based on network flow metadata, estimate the likelihood "
    "that the activity represents a cyberattack. Respond with JSON: "
    "{\"probability\": \"XX%\", \"attack_type\": \"TYPE\"}."
)

def build_prompt(row):
    return (
        f"Analyze this network activity:\n"
        f"- Timestamp: {row['Timestamp']}\n"
        f"- Source IP: {row['Source IP']}\n"
        f"- Destination IP: {row['Destination IP']}\n"
        f"- Protocol: {row['Protocol']}\n"
        f"- Port: {row['Port']}\n"
        f"- Packet Size: {row['Packet Size']}\n"
        f"- Info: {row['Info']}\n\n"
        "Return only the JSON object."
    )

# Apply Detections and GPT
llm_probs = []
llm_types = []
final_labels = []

for i, row in df.iterrows():
    # Rule & anomaly
    rule_flag = rule(row)
    anomaly_flag = anomaly(row)
    score = rule_flag + anomaly_flag

    # GPT call
    if RUN_LLM:
        try:
            response = openai.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system_msg},
                    {"role": "user", "content": build_prompt(row)}
                ],
                temperature=0.3,
                max_tokens=100,
            )
            reply = response.choices[0].message.content
            print(f"[{i+1}] {reply}")
            parsed = json.loads(reply)
            prob = int(parsed["probability"].replace("%", "").strip())
            attack_type = parsed["attack_type"]
        except Exception as e:
            print(f"Error on row {i+1}: {e}")
            prob = 0
            attack_type = "Error"
        time.sleep(1.1)
    else:
        prob = 0
        attack_type = "Skipped"

    # Final label logic
    if score >= 2 or prob >= 70:
        label = "High"
    elif score == 1 or 40 <= prob < 70:
        label = "Medium"
    else:
        label = "Low"

    llm_probs.append(f"{prob}%")
    llm_types.append(attack_type)
    final_labels.append(label)

# Append Output
df["Rule"] = df.apply(rule, axis=1)
df["Anomaly"] = df.apply(anomaly, axis=1)
df["Score"] = df["Rule"] + df["Anomaly"]
df["LLM_Probability"] = llm_probs
df["LLM_Type"] = llm_types
df["Final_Label"] = final_labels

# Save Results
df.to_csv(output_file, index=False)
print(f"\nFinal combined results saved to {output_file}")

# Ground Truth Evaluation
if "Ground_Truth" in df.columns:
    y_true = df["Ground_Truth"].tolist()

    # Binary predictions per method
    y_rule    = df["Rule"].tolist()
    y_anomaly = df["Anomaly"].tolist()
    y_llm     = [1 if int(p.replace("%", "")) >= 70 else 0 for p in df["LLM_Probability"]]
    y_hybrid  = [1 if label in ("High", "Medium") else 0 for label in df["Final_Label"]]

    def metrics(y_pred):
        return {
            "Accuracy":  round(accuracy_score(y_true, y_pred), 3),
            "Precision": round(precision_score(y_true, y_pred, zero_division=0), 3),
            "Recall":    round(recall_score(y_true, y_pred, zero_division=0), 3),
            "F1":        round(f1_score(y_true, y_pred, zero_division=0), 3),
        }

    results = {
        "Rule-Based":    metrics(y_rule),
        "Anomaly-Based": metrics(y_anomaly),
        "LLM-Only":      metrics(y_llm),
        "Hybrid":        metrics(y_hybrid),
    }

    # Print comparison table
    col_w = 15
    header = f"{'Method':<{col_w}} {'Accuracy':>10} {'Precision':>10} {'Recall':>10} {'F1':>10}"
    print("\n" + "=" * len(header))
    print("Detection Method Comparison")
    print("=" * len(header))
    print(header)
    print("-" * len(header))
    for method, m in results.items():
        print(f"{method:<{col_w}} {m['Accuracy']:>10} {m['Precision']:>10} {m['Recall']:>10} {m['F1']:>10}")
    print("=" * len(header))
else:
    print("\nNote: Ground_Truth column not found. Re-run gen.py to regenerate traffic.csv with ground truth labels.")
