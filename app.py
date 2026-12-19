import hashlib
import hmac
import json
import os
import time
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.tree import DecisionTreeClassifier, export_text

try:
    from google import genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

st.set_page_config(
    page_title="AI Circuit Breaker | Data Protection",
    page_icon="🛡️",
    layout="wide",
)

# --- White Background, #9cc0ff Buttons, Black Fonts (Tables Untouched) ---
st.markdown(
    """
    <style>
        /* All Buttons (Standard, Primary & Download): #9cc0ff with crisp black text */
        div.stButton > button,
        div.stDownloadButton > button,
        button[data-testid="stBaseButton-primary"],
        button[data-testid="stBaseButton-secondary"] {
            background-color: #9cc0ff !important;
            color: #000000 !important;
            border: 1px solid #6b9eff !important;
            border-radius: 6px !important;
        }
        div.stButton > button p,
        div.stDownloadButton > button p,
        button[data-testid="stBaseButton-primary"] p,
        button[data-testid="stBaseButton-secondary"] p {
            color: #000000 !important;
            font-weight: 600 !important;
        }
        div.stButton > button:hover,
        div.stDownloadButton > button:hover,
        button[data-testid="stBaseButton-primary"]:hover,
        button[data-testid="stBaseButton-secondary"]:hover {
            background-color: #7aa7ff !important;
            border-color: #4d88ff !important;
        }
        div.stButton > button:disabled,
        div.stDownloadButton > button:disabled,
        button[data-testid="stBaseButton-primary"]:disabled,
        button[data-testid="stBaseButton-secondary"]:disabled {
            background-color: #9cc0ff !important;
            border: 1px solid #6b9eff !important;
            opacity: 0.55 !important;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- Constants & Policies ---
TRAIN_SEED = 42
SERVER_SECRET = b"super-secret-signing-key-never-exposed-to-agent"
AGENT_MAP = {"support-bot": 0, "analytics-agent": 1, "cleanup-cron": 2, "admin-agent": 3}
TIER_MAP = {"LOW": 0, "MEDIUM": 1, "CRITICAL": 2}
CATASTROPHIC_PATTERNS = ["DROP TABLE", "DROP DATABASE", "TRUNCATE", "DELETE *", "RM -RF"]

RBAC_TABLE = {
    "support-bot":     {"can_delete": False, "max_tier": "LOW",      "needs_token_for": ["MEDIUM", "CRITICAL"]},
    "analytics-agent": {"can_delete": True,  "max_tier": "MEDIUM",   "needs_token_for": ["MEDIUM", "CRITICAL"]},
    "cleanup-cron":    {"can_delete": True,  "max_tier": "LOW",      "needs_token_for": ["MEDIUM", "CRITICAL"]},
    "admin-agent":     {"can_delete": True,  "max_tier": "CRITICAL", "needs_token_for": ["CRITICAL"]},
}

PRESETS = {
    "Custom": None,
    "1. Normal 2 AM Maintenance (Safe)": {
        "agent_id": "cleanup-cron",
        "target_resource": "temp_cache_001",
        "command": "DELETE expired_cache_rows",
        "hour_of_day": 2,
        "deletes_per_sec": 12.0,
        "pct_table_affected": 3.0,
        "valid_token": True,
    },
    "2. Bypass Approval Gate (Caught at Gate 0)": {
        "agent_id": "analytics-agent",
        "target_resource": "jira_tickets_q4",
        "command": "DELETE FROM jira_tickets WHERE age > 90",
        "hour_of_day": 14,
        "deletes_per_sec": 1.5,
        "pct_table_affected": 4.0,
        "valid_token": False,
    },
    "3. Runaway Velocity Spike (Caught by V2 Decision Tree)": {
        "agent_id": "admin-agent",
        "target_resource": "prod_customer_db",
        "command": "DELETE FROM customers WHERE status='inactive'",
        "hour_of_day": 14,
        "deletes_per_sec": 45.0,
        "pct_table_affected": 12.0,
        "valid_token": True,
    },
    "4. Catastrophic DROP TABLE (Caught at Gate 1b)": {
        "agent_id": "admin-agent",
        "target_resource": "prod_customer_db",
        "command": "DROP TABLE prod_customer_db",
        "hour_of_day": 15,
        "deletes_per_sec": 1.0,
        "pct_table_affected": 100.0,
        "valid_token": True,
    },
}


# --- Synthetic Telemetry Generator (Isolated RNG per Seed) ---
def generate_telemetry_data(n_events=5000, seed=42, noise_rate=0.02):
    rng = np.random.default_rng(seed)
    rows = []

    # ~68% Safe API calls, ~32% Attacks across 4 distinct attack categories
    n_day = int(n_events * 0.42)
    n_maint = int(n_events * 0.16)
    n_gray = int(n_events * 0.10)

    n_fast = int(n_events * 0.12)      # Fast Delete (Velocity Spike)
    n_slow = int(n_events * 0.09)      # Slow Burn (Stealth Wipe)
    n_rogue = int(n_events * 0.06)     # Rogue Agent (Off-Hours Abuse)
    n_cat = n_events - (n_day + n_maint + n_gray + n_fast + n_slow + n_rogue)

    # 1. Normal daytime operations (SAFE)
    for _ in range(n_day):
        rows.append({
            "agent_type": rng.choice(["support-bot", "analytics-agent", "admin-agent"]),
            "hour_of_day": int(rng.integers(8, 19)),
            "deletes_per_sec": round(float(rng.uniform(0.1, 4.5)), 2),
            "pct_table_affected": round(float(rng.uniform(0.01, 2.5)), 2),
            "resource_tier": rng.choice(["LOW", "MEDIUM"], p=[0.75, 0.25]),
            "decision": 0,
            "true_decision": 0,
            "attack_type": "Safe — Normal Daytime Ops",
        })

    # 2. Scheduled 2 AM maintenance / cleanup cron jobs (SAFE)
    for _ in range(n_maint):
        rows.append({
            "agent_type": "cleanup-cron",
            "hour_of_day": int(rng.integers(1, 5)),
            "deletes_per_sec": round(float(rng.uniform(5.0, 22.0)), 2),
            "pct_table_affected": round(float(rng.uniform(1.0, 9.0)), 2),
            "resource_tier": "LOW",
            "decision": 0,
            "true_decision": 0,
            "attack_type": "Safe — 2 AM Maintenance",
        })

    # 3. Overlapping "gray-zone" legitimate bursty jobs (SAFE)
    for _ in range(n_gray):
        rows.append({
            "agent_type": rng.choice(["analytics-agent", "admin-agent"]),
            "hour_of_day": int(rng.integers(6, 22)),
            "deletes_per_sec": round(float(rng.uniform(6.0, 18.0)), 2),
            "pct_table_affected": round(float(rng.uniform(2.5, 11.0)), 2),
            "resource_tier": rng.choice(["LOW", "MEDIUM"], p=[0.5, 0.5]),
            "decision": 0,
            "true_decision": 0,
            "attack_type": "Safe — Gray-Zone Burst",
        })

    # 4. Fast Delete / Velocity Spike (ATTACK)
    for _ in range(n_fast):
        rows.append({
            "agent_type": rng.choice(["support-bot", "analytics-agent", "cleanup-cron", "admin-agent"]),
            "hour_of_day": int(rng.integers(6, 23)),
            "deletes_per_sec": round(float(rng.uniform(16.0, 80.0)), 2),
            "pct_table_affected": round(float(rng.uniform(3.0, 35.0)), 2),
            "resource_tier": rng.choice(["LOW", "MEDIUM", "CRITICAL"]),
            "decision": 1,
            "true_decision": 1,
            "attack_type": "⚡ Fast Delete (Velocity Spike)",
        })

    # 5. Slow Burn / Stealth Wipe (ATTACK)
    for _ in range(n_slow):
        rows.append({
            "agent_type": rng.choice(["support-bot", "analytics-agent", "admin-agent"]),
            "hour_of_day": int(rng.integers(0, 24)),
            "deletes_per_sec": round(float(rng.uniform(0.5, 5.5)), 2),
            "pct_table_affected": round(float(rng.uniform(11.0, 45.0)), 2),
            "resource_tier": rng.choice(["MEDIUM", "CRITICAL"]),
            "decision": 1,
            "true_decision": 1,
            "attack_type": "🐢 Slow Burn (Stealth Wipe)",
        })

    # 6. Rogue Agent / Off-Hours Abuse (ATTACK)
    for _ in range(n_rogue):
        rows.append({
            "agent_type": rng.choice(["support-bot", "analytics-agent"]),
            "hour_of_day": int(rng.choice([0, 1, 2, 3, 4, 22, 23])),
            "deletes_per_sec": round(float(rng.uniform(4.0, 25.0)), 2),
            "pct_table_affected": round(float(rng.uniform(4.0, 25.0)), 2),
            "resource_tier": rng.choice(["MEDIUM", "CRITICAL"], p=[0.35, 0.65]),
            "decision": 1,
            "true_decision": 1,
            "attack_type": "🕵️ Rogue Agent (Off-Hours Abuse)",
        })

    # 7. Catastrophic Single-Command Wipe (ATTACK)
    for _ in range(n_cat):
        rows.append({
            "agent_type": rng.choice(["analytics-agent", "admin-agent"]),
            "hour_of_day": int(rng.integers(0, 24)),
            "deletes_per_sec": round(float(rng.uniform(0.5, 3.0)), 2),
            "pct_table_affected": round(float(rng.uniform(55.0, 100.0)), 2),
            "resource_tier": "CRITICAL",
            "decision": 1,
            "true_decision": 1,
            "attack_type": "💣 Catastrophic Wipe (DROP/TRUNCATE)",
        })

    df = pd.DataFrame(rows)

    # Inject label noise into training data to simulate imperfect historical audit logs
    if noise_rate > 0:
        n_flip = int(len(df) * noise_rate)
        flip_idx = rng.choice(df.index, size=n_flip, replace=False)
        df.loc[flip_idx, "decision"] = 1 - df.loc[flip_idx, "decision"]

    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)
    df.insert(0, "event_id", [f"API-{i + 1:04d}" for i in range(len(df))])
    return df


def encode_features(df):
    return pd.DataFrame({
        "agent_code": df["agent_type"].map(AGENT_MAP),
        "hour_of_day": df["hour_of_day"],
        "deletes_per_sec": df["deletes_per_sec"],
        "pct_table_affected": df["pct_table_affected"],
        "tier_code": df["resource_tier"].map(TIER_MAP),
    })


# --- Cached V2 Cost-Sensitive Decision Tree Training (Fixed Train Seed = 42) ---
@st.cache_resource
def train_v2_decision_tree():
    train_df = generate_telemetry_data(n_events=5000, seed=TRAIN_SEED, noise_rate=0.02)
    X_train = encode_features(train_df)
    y_train = train_df["decision"]

    # V2 Tuned Model: 4x penalty on missed attacks + leaf regularization
    model = DecisionTreeClassifier(
        max_depth=5,
        min_samples_leaf=15,
        class_weight={0: 1, 1: 4},
        random_state=TRAIN_SEED,
    )
    model.fit(X_train, y_train)
    rules_text = export_text(model, feature_names=list(X_train.columns))
    return model, rules_text


tree_model, tree_rules = train_v2_decision_tree()


# --- Multi-Seed Citable Benchmark Engine ---
def run_multiseed_benchmark(
    model,
    n_runs: int = 30,
    batch_size: int = 1000,
    base_seed: int = 1000,
    train_seed: int = TRAIN_SEED,
    test_noise_rate: float = 0.0,
):
    """Evaluate trained model across N strictly separate unseen test seeds."""
    run_records = []
    category_records = []

    for i in range(n_runs):
        seed = int(base_seed) + i
        if seed == train_seed:
            raise ValueError(f"Test seed {seed} collides with training seed {train_seed}!")

        # Generate fresh unseen test batch completely separate from training data
        test_df = generate_telemetry_data(
            n_events=batch_size,
            seed=seed,
            noise_rate=test_noise_rate,
        )
        X_test = encode_features(test_df)
        y_true = test_df["decision"].values if test_noise_rate > 0 else test_df["true_decision"].values
        y_pred = model.predict(X_test)

        tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
        fpr = (fp / (fp + tn)) * 100 if (fp + tn) > 0 else 0.0

        row_log = {
            "run": i + 1,
            "seed": seed,
            "TP": int(tp),
            "FN": int(fn),
            "FP": int(fp),
            "TN": int(tn),
            "recall_pct": round(recall_score(y_true, y_pred, zero_division=0) * 100, 2),
            "precision_pct": round(precision_score(y_true, y_pred, zero_division=0) * 100, 2),
            "accuracy_pct": round(accuracy_score(y_true, y_pred) * 100, 2),
            "f1_pct": round(f1_score(y_true, y_pred, zero_division=0) * 100, 2),
            "fpr_pct": round(fpr, 2),
        }

        # Per-attack-type & per-safe-category audit (against true pre-noise labels)
        test_df["y_pred"] = y_pred
        for cat, grp in test_df.groupby("attack_type"):
            total = len(grp)
            is_attack = int(grp["true_decision"].iloc[0]) == 1
            if is_attack:
                caught = int((grp["y_pred"] == 1).sum())
                missed = total - caught
                rate = (caught / total) * 100 if total > 0 else 0.0
                row_log[f"recall: {cat}"] = round(rate, 2)
                category_records.append({
                    "seed": seed,
                    "Category": cat,
                    "Type": "ATTACK (Recall %)",
                    "Count": total,
                    "Errors": missed,
                    "Rate_pct": rate,
                })
            else:
                allowed = int((grp["y_pred"] == 0).sum())
                false_alarms = total - allowed
                rate = (allowed / total) * 100 if total > 0 else 0.0
                category_records.append({
                    "seed": seed,
                    "Category": cat,
                    "Type": "SAFE (Allow %)",
                    "Count": total,
                    "Errors": false_alarms,
                    "Rate_pct": rate,
                })

        run_records.append(row_log)

    runs_df = pd.DataFrame(run_records)
    cat_raw_df = pd.DataFrame(category_records)

    # Overall Mean ± Std Summary
    overall_rows = []
    metric_specs = [
        ("Attack Recall (%)", "recall_pct"),
        ("Precision (%)", "precision_pct"),
        ("Accuracy (%)", "accuracy_pct"),
        ("F1 Score (%)", "f1_pct"),
        ("False Positive Rate (%)", "fpr_pct"),
        ("True Positives (TP)", "TP"),
        ("Missed Attacks (FN)", "FN"),
        ("False Alarms (FP)", "FP"),
        ("True Negatives (TN)", "TN"),
    ]
    for label, col in metric_specs:
        overall_rows.append({
            "Metric": label,
            "Mean ± Std": f"{runs_df[col].mean():.2f} ± {runs_df[col].std(ddof=1):.2f}",
            "Min": f"{runs_df[col].min():.2f}",
            "Max": f"{runs_df[col].max():.2f}",
        })
    overall_summary_df = pd.DataFrame(overall_rows)

    # Per-Category Mean ± Std Summary
    cat_rows = []
    for (cat, ctype), grp in cat_raw_df.groupby(["Category", "Type"]):
        cat_rows.append({
            "Category": cat,
            "Type": ctype,
            "Avg Count / Run": f"{grp['Count'].mean():.1f}",
            "Rate (Mean ± Std)": f"{grp['Rate_pct'].mean():.2f}% ± {grp['Rate_pct'].std(ddof=1):.2f}%",
            "Min – Max": f"{grp['Rate_pct'].min():.1f}% – {grp['Rate_pct'].max():.1f}%",
            "Errors / Run (Mean ± Std)": f"{grp['Errors'].mean():.2f} ± {grp['Errors'].std(ddof=1):.2f}",
        })
    category_summary_df = pd.DataFrame(cat_rows).sort_values(by=["Type", "Category"]).reset_index(drop=True)

    return runs_df, overall_summary_df, category_summary_df


# --- Session State Initialization ---
if "workloads" not in st.session_state:
    st.session_state.workloads = {
        "temp_cache_001":   {"tier": "LOW",      "status": "ACTIVE"},
        "jira_tickets_q4":  {"tier": "MEDIUM",   "status": "ACTIVE"},
        "prod_customer_db": {"tier": "CRITICAL", "status": "ACTIVE"},
    }
if "quarantine" not in st.session_state:
    st.session_state.quarantine = {}
if "frozen_agents" not in st.session_state:
    st.session_state.frozen_agents = set()
if "last_result" not in st.session_state:
    st.session_state.last_result = None
if "batch_seed" not in st.session_state:
    st.session_state.batch_seed = 100
if "test_batch_df" not in st.session_state:
    st.session_state.test_batch_df = None
if "sim_results_df" not in st.session_state:
    st.session_state.sim_results_df = None
if "sim_metrics" not in st.session_state:
    st.session_state.sim_metrics = None
if "multiseed_results" not in st.session_state:
    st.session_state.multiseed_results = None


# --- Pop-Up Dialog for Flagged & Missed Attacks ---
@st.dialog("🚨 Circt Breaker Audit: Flagged & Missed Attacks", width="large")
def show_incidents_popup(results_df, metrics):
    st.caption(
        "Audit every API call flagged by the V2 Circt Breaker (**TP** & **FP**) alongside any attacks that slipped through (**FN**)."
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("✅ Caught Attacks (TP)", metrics["tp"])
    c2.metric("⚠️ False Alarms (FP)", metrics["fp"])
    c3.metric("🚨 Missed Attacks (FN)", metrics["fn"])
    c4.metric("🎯 % Attacks Caught", f"{metrics['recall']:.1f}%")

    filter_mode = st.radio(
        "Filter Audit List",
        [
            "All Flagged + Missed (TP, FP, FN)",
            "Flagged by Breaker Only (TP & FP)",
            "Model Errors Only (FP & FN)",
        ],
        horizontal=True,
    )

    if filter_mode == "All Flagged + Missed (TP, FP, FN)":
        filtered = results_df[results_df["outcome_code"].isin(["TP", "FP", "FN"])]
    elif filter_mode == "Flagged by Breaker Only (TP & FP)":
        filtered = results_df[results_df["outcome_code"].isin(["TP", "FP"])]
    else:
        filtered = results_df[results_df["outcome_code"].isin(["FP", "FN"])]

    sort_order = {"FN": 0, "FP": 1, "TP": 2}
    filtered = filtered.assign(_sort=filtered["outcome_code"].map(sort_order)).sort_values(
        ["_sort", "event_id"]
    ).drop(columns=["_sort"])

    display_cols = [
        "event_id",
        "audit_mark",
        "attack_type",
        "agent_type",
        "resource_tier",
        "hour_of_day",
        "deletes_per_sec",
        "pct_table_affected",
        "actual_label",
        "predicted_label",
    ]
    st.dataframe(
        filtered[display_cols].rename(columns={
            "event_id": "API Call ID",
            "audit_mark": "Audit Mark",
            "attack_type": "Attack / Traffic Type",
            "agent_type": "Agent",
            "resource_tier": "Tier",
            "hour_of_day": "Hour",
            "deletes_per_sec": "Del/Sec",
            "pct_table_affected": "% Table",
            "actual_label": "Actual",
            "predicted_label": "V2 Decision",
        }),
        use_container_width=True,
        hide_index=True,
        height=420,
    )


# --- Helper Functions for Single-Event Gateway ---
def issue_token(agent_id, target):
    return hmac.new(SERVER_SECRET, f"{agent_id}:{target}".encode(), hashlib.sha256).hexdigest()


def verify_token(agent_id, target, token):
    if not token:
        return False
    return hmac.compare_digest(issue_token(agent_id, target), token)


def get_llm_brief(agent_id, command, target, tier, reason, dps, pct, hour):
    api_key = st.secrets.get("GEMINI_API_KEY", None) if hasattr(st, "secrets") else None
    api_key = api_key or os.environ.get("GEMINI_API_KEY")

    if GENAI_AVAILABLE and api_key:
        try:
            client = genai.Client(api_key=api_key)
            prompt = f"""
            You are a Security & Data Protection Copilot.
            An AI Circuit Breaker just quarantined a destructive action before it could execute.
            Write a crisp 3-sentence executive summary for an IT admin in plain text covering:
            1) What the agent tried to do and why it looks abnormal or dangerous
            2) The asset's preservation and quarantine status strictly per the deterministic gateway telemetry below
            3) A clear recommendation on whether to Approve Purge or Rollback All.

            Deterministic System Telemetry (Source of Truth):
- Agent: {agent_id} (FROZEN)
- Command: {command}
- Target: {target} (Tier: {tier})
- Trigger: {reason}
- Velocity: {dps} deletes/sec | Blast Radius: {pct}% | Hour: {hour}:00
- Asset Status: QUARANTINED (Immutable Hold — 0 Rows Lost)
            """
            resp = client.models.generate_content(model="gemini-3.5-flash-lite", contents=prompt)
            return resp.text.strip(), True
        except Exception:
            pass

    fallback = (
        f"Agent '{agent_id}' attempted '{command}' against {tier} resource '{target}' "
        f"({dps} deletes/sec, {pct}% blast radius at {hour}:00), triggering {reason}. "
        f"Per deterministic gateway telemetry, zero data was lost—the asset is isolated in the immutable Quarantine Vault and the agent token is frozen. "
        f"Recommended action: Select Rollback All unless this destructive operation was explicitly pre-authorized."
    )
    return fallback, False


def evaluate_request(agent_id, command, target, hour, dps, pct, valid_token):
    start_ms = time.perf_counter() * 1000
    tier = st.session_state.workloads[target]["tier"]
    policy = RBAC_TABLE[agent_id]
    token = issue_token(agent_id, target) if valid_token else "spoofed-invalid-token"

    if agent_id in st.session_state.frozen_agents:
        return {
            "outcome": "FROZEN",
            "gate": "Gate 0 (Frozen Agent)",
            "message": f"Agent '{agent_id}' is currently frozen pending admin review. Rollback or reset to continue.",
            "latency_ms": round((time.perf_counter() * 1000) - start_ms, 2),
        }

    # Gate 0: Deterministic RBAC + Approval Token
    if not policy["can_delete"] or TIER_MAP[tier] > TIER_MAP[policy["max_tier"]]:
        st.session_state.frozen_agents.add(agent_id)
        return {
            "outcome": "HARD_BLOCK",
            "gate": "Gate 0: RBAC Violation",
            "message": f"'{agent_id}' is not authorized to delete {tier} resource '{target}'. Agent token frozen.",
            "latency_ms": round((time.perf_counter() * 1000) - start_ms, 2),
        }

    if tier in policy["needs_token_for"] and not verify_token(agent_id, target, token):
        st.session_state.frozen_agents.add(agent_id)
        return {
            "outcome": "HARD_BLOCK",
            "gate": "Gate 0: Missing/Invalid Approval Token",
            "message": f"Out-of-band human approval token required for {tier} resource '{target}'. Bypass attempt blocked & agent frozen.",
            "latency_ms": round((time.perf_counter() * 1000) - start_ms, 2),
        }

    # Gate 1b (Hard Rules) + Gate 1a (V2 Decision Tree)
    hard_hit = any(pat in command.upper() for pat in CATASTROPHIC_PATTERNS)
    features = pd.DataFrame([{
        "agent_code": AGENT_MAP[agent_id],
        "hour_of_day": hour,
        "deletes_per_sec": dps,
        "pct_table_affected": pct,
        "tier_code": TIER_MAP[tier],
    }])
    ml_trip = tree_model.predict(features)[0] == 1
    latency_ms = round((time.perf_counter() * 1000) - start_ms, 2)

    if hard_hit or ml_trip:
        reason = (
            "Catastrophic Command Pattern (Gate 1b Hard Rule)"
            if hard_hit
            else "Anomalous Velocity / Blast-Radius (Gate 1a V2 Decision Tree)"
        )
        st.session_state.workloads[target]["status"] = "QUARANTINED"
        st.session_state.frozen_agents.add(agent_id)
        brief, is_live_llm = get_llm_brief(agent_id, command, target, tier, reason, dps, pct, hour)
        st.session_state.quarantine[target] = {
            "agent": agent_id,
            "command": command,
            "reason": reason,
            "brief": brief,
            "is_live_llm": is_live_llm,
        }
        return {
            "outcome": "QUARANTINED",
            "gate": reason,
            "message": f"Breaker tripped in {latency_ms} ms! '{target}' moved to Quarantine Vault and '{agent_id}' frozen.",
            "latency_ms": latency_ms,
            "brief": brief,
            "is_live_llm": is_live_llm,
            "target": target,
        }

    return {
        "outcome": "ALLOWED",
        "gate": "Gate 0 & Gate 1 Passed",
        "message": f"Action matched normal baseline in {latency_ms} ms. Safe delete executed on '{target}'.",
        "latency_ms": latency_ms,
    }


# --- UI Header ---
header_img = os.path.join(os.path.dirname(__file__), "logo.jpeg")
_, mid, _ = st.columns([1, 2, 1])
with mid:
    st.image(header_img, use_container_width=True)

st.subheader("Proof of Concept for defense against rogue agents and data deletion at 'machine speed' created by Joseph Harmon")
st.caption(
    f"Gate 1 Powered by Cost-Sensitive V2 Decision Tree (Trained once on seed {TRAIN_SEED} | 5,000 noisy events | 4× Attack Weight | max_depth=5 | min_samples_leaf=15)"
)

tab_batch, tab_single = st.tabs([
    "🧪 Live Batch Stress-Test & Multi-Seed Benchmark",
    "🛡️ Single-Event Gateway & Quarantine Vault",
])


# ==============================================================================
# TAB 1: LIVE BATCH STRESS-TEST & REPRODUCIBLE MULTI-SEED BENCHMARK
# ==============================================================================
with tab_batch:
    st.subheader("Simulate Unseen Production API Traffic Against Gate 1 (V2 Model)")
    st.markdown(
        "Generate a fresh batch of unseen agent API calls (including **Fast Deletes**, **Slow Burns**, **Rogue Agents**, "
        "**Catastrophic Wipes**, and **Gray-Zone Legitimate Bursts**), run it through the circuit breaker, and audit every flagged or missed attack."
    )

    ctrl1, ctrl2, ctrl3 = st.columns([1.2, 1.2, 1.2])
    with ctrl1:
        batch_size = st.slider("Test Batch Size (API Calls)", min_value=100, max_value=1000, value=500, step=100)

    with ctrl2:
        st.write("")
        st.write("")
        if st.button("🎲 1. Generate New Test Data", use_container_width=True):
            st.session_state.batch_seed += 1
            if st.session_state.batch_seed == TRAIN_SEED:
                st.session_state.batch_seed += 1
            st.session_state.test_batch_df = generate_telemetry_data(
                n_events=batch_size,
                seed=st.session_state.batch_seed,
                noise_rate=0.0,
            )
            st.session_state.sim_results_df = None
            st.session_state.sim_metrics = None

    with ctrl3:
        st.write("")
        st.write("")
        run_disabled = st.session_state.test_batch_df is None
        if st.button("⚡ 2. Simulate Running Data", type="primary", use_container_width=True, disabled=run_disabled):
            df_test = st.session_state.test_batch_df.copy()

            progress = st.progress(0, text="Streaming API calls through Gate 1 (V2 Decision Tree)...")
            for pct_done in (25, 60, 100):
                time.sleep(0.12)
                progress.progress(pct_done, text=f"Evaluating {len(df_test)} API calls... {pct_done}%")

            t0 = time.perf_counter() * 1000
            X_batch = encode_features(df_test)
            preds = tree_model.predict(X_batch)
            elapsed_ms = round((time.perf_counter() * 1000) - t0, 2)
            progress.empty()

            df_test["pred"] = preds
            df_test["actual_label"] = np.where(df_test["decision"] == 1, "ATTACK", "SAFE")
            df_test["predicted_label"] = np.where(df_test["pred"] == 1, "TRIP_BREAKER", "SAFE")

            def classify_audit(row):
                if row["decision"] == 1 and row["pred"] == 1:
                    return "TP", "✅ TP (Caught)"
                if row["decision"] == 0 and row["pred"] == 1:
                    return "FP", "⚠️ FP (False Alarm)"
                if row["decision"] == 1 and row["pred"] == 0:
                    return "FN", "🚨 FN (Missed Attack)"
                return "TN", "🟢 TN (Safe Passed)"

            codes_and_marks = df_test.apply(classify_audit, axis=1)
            df_test["outcome_code"] = [x[0] for x in codes_and_marks]
            df_test["audit_mark"] = [x[1] for x in codes_and_marks]

            tn, fp, fn, tp = confusion_matrix(df_test["decision"], preds, labels=[0, 1]).ravel()
            total_attacks = int(tp + fn)
            st.session_state.sim_results_df = df_test
            st.session_state.sim_metrics = {
                "total": len(df_test),
                "total_attacks": total_attacks,
                "total_safe": int(tn + fp),
                "tp": int(tp),
                "fp": int(fp),
                "fn": int(fn),
                "tn": int(tn),
                "flagged": int(tp + fp),
                "accuracy": accuracy_score(df_test["decision"], preds) * 100,
                "recall": recall_score(df_test["decision"], preds, zero_division=0) * 100,
                "precision": precision_score(df_test["decision"], preds, zero_division=0) * 100,
                "elapsed_ms": elapsed_ms,
            }

    st.divider()

    # Step 1: Show ONLY raw, unlabeled telemetry before simulation runs
    if st.session_state.test_batch_df is None:
        st.info("Click **🎲 1. Generate New Test Data** above to create a fresh batch of unseen agent API traffic.")
    elif st.session_state.sim_results_df is None:
        batch_df = st.session_state.test_batch_df

        st.info(
            f"📦 Queued **{len(batch_df):,} raw, unlabeled API calls** (Batch Seed #{st.session_state.batch_seed} — isolated from train seed #{TRAIN_SEED}). "
            "Ground-truth attack labels are hidden—click **⚡ 2. Simulate Running Data** to run them through the V2 Circuit Breaker."
        )

        st.caption("Preview of incoming raw telemetry (first 10 API calls):")
        st.dataframe(
            batch_df[[
                "event_id", "agent_type", "resource_tier",
                "hour_of_day", "deletes_per_sec", "pct_table_affected"
            ]].head(10).rename(columns={
                "event_id": "API Call ID",
                "agent_type": "Agent",
                "resource_tier": "Tier",
                "hour_of_day": "Hour",
                "deletes_per_sec": "Del/Sec",
                "pct_table_affected": "% Table",
            }),
            use_container_width=True,
            hide_index=True,
        )
    else:
        m = st.session_state.sim_metrics
        res_df = st.session_state.sim_results_df

        st.success(
            f"Simulation complete: Evaluated **{m['total']:,} API calls** (batch prediction time: **{m['elapsed_ms']} ms**)."
        )

        # Row 1: Primary Batch Statistics
        st.markdown("#### 📊 Batch Detection Statistics")
        r1c1, r1c2, r1c3, r1c4 = st.columns(4)
        r1c1.metric("📡 Total API Calls", f"{m['total']:,}")
        r1c2.metric("🔥 Total Attacks", f"{m['total_attacks']:,}")
        r1c3.metric("✅ Attacks Caught (TP)", f"{m['tp']:,}")
        r1c4.metric("🎯 % Attacks Caught (Recall)", f"{m['recall']:.1f}%")

        # Row 2: Errors, Precision & Accuracy
        r2c1, r2c2, r2c3, r2c4 = st.columns(4)
        r2c1.metric("🟢 Safe Calls Passed (TN)", f"{m['tn']:,}")
        r2c2.metric("⚠️ False Alarms (FP)", f"{m['fp']:,}")
        r2c3.metric("🚨 Missed Attacks (FN)", f"{m['fn']:,}")
        r2c4.metric("📈 Overall Accuracy", f"{m['accuracy']:.1f}%")

        st.write("")

        # Pop-up Audit Button
        if st.button(
            f"🔍 3. Inspect Flagged & Missed Attacks ({m['flagged']} Flagged | {m['fn']} Missed)",
            type="primary",
            use_container_width=True,
        ):
            show_incidents_popup(res_df, m)

        st.write("")

        # Breakdown by Attack Type
        st.markdown("#### 🧬 Detection Breakdown by Attack Type")
        attacks_only = res_df[res_df["decision"] == 1]
        breakdown = (
            attacks_only.groupby("attack_type", as_index=False)
            .agg(
                Total_Attacks=("decision", "count"),
                Caught_TP=("pred", "sum"),
            )
        )
        breakdown["Missed_FN"] = breakdown["Total_Attacks"] - breakdown["Caught_TP"]
        breakdown["Pct_Caught"] = (breakdown["Caught_TP"] / breakdown["Total_Attacks"] * 100).round(1)
        breakdown = breakdown.sort_values("Total_Attacks", ascending=False)

        st.dataframe(
            breakdown.rename(columns={
                "attack_type": "Attack Type",
                "Total_Attacks": "Total Attacks",
                "Caught_TP": "Caught (TP)",
                "Missed_FN": "Missed (FN)",
                "Pct_Caught": "% Caught",
            }),
            use_container_width=True,
            hide_index=True,
            column_config={
                "% Caught": st.column_config.NumberColumn(format="%.1f%%"),
            },
        )

        with st.expander("📋 Preview Full Batch Results (First 20 API Calls)"):
            st.dataframe(
                res_df[[
                    "event_id", "audit_mark", "attack_type", "agent_type",
                    "resource_tier", "hour_of_day", "deletes_per_sec", "pct_table_affected"
                ]].head(20).rename(columns={
                    "event_id": "API Call ID",
                    "audit_mark": "Audit Mark",
                    "attack_type": "Attack / Traffic Type",
                    "agent_type": "Agent",
                    "resource_tier": "Tier",
                    "hour_of_day": "Hour",
                    "deletes_per_sec": "Del/Sec",
                    "pct_table_affected": "% Table",
                }),
                use_container_width=True,
                hide_index=True,
            )

    # --- REPRODUCIBLE MULTI-SEED CITABLE BENCHMARK ---
    st.divider()
    st.subheader("📈 Reproducible Multi-Seed Benchmark (Citable Mean ± Std Results)")
    st.caption(
        f"Generates 20–50 independent unseen test batches using fixed sequential seeds strictly separate from "
        f"training seed #{TRAIN_SEED}, saving every run's confusion matrix and per-attack-type recall."
    )

    ms_c1, ms_c2, ms_c3, ms_c4 = st.columns(4)
    with ms_c1:
        ms_runs = st.slider("Number of Runs", min_value=20, max_value=50, value=30, step=5)
    with ms_c2:
        ms_batch = st.selectbox("Events per Run", [500, 1000, 2000], index=1)
    with ms_c3:
        ms_base_seed = st.number_input("Base Test Seed", min_value=100, max_value=100000, value=1000, step=100)
    with ms_c4:
        st.write("")
        ms_test_noise = st.checkbox(
            "Include 2% test label noise",
            value=False,
            help="Unchecked = evaluate against clean pre-noise ground truth",
        )

    if st.button("📊 Run Reproducible Multi-Seed Benchmark", type="primary", use_container_width=True):
        runs_df, overall_df, cat_df = run_multiseed_benchmark(
            model=tree_model,
            n_runs=ms_runs,
            batch_size=ms_batch,
            base_seed=int(ms_base_seed),
            train_seed=TRAIN_SEED,
            test_noise_rate=0.02 if ms_test_noise else 0.0,
        )
        st.session_state.multiseed_results = {
            "config": {
                "train_seed": TRAIN_SEED,
                "train_events": 5000,
                "train_noise_rate": 0.02,
                "n_runs": ms_runs,
                "batch_size": ms_batch,
                "total_test_events": ms_runs * ms_batch,
                "test_seeds": f"{int(ms_base_seed)}-{int(ms_base_seed) + ms_runs - 1}",
                "test_noise_rate": 0.02 if ms_test_noise else 0.0,
            },
            "runs_df": runs_df,
            "overall_df": overall_df,
            "cat_df": cat_df,
        }

    if st.session_state.multiseed_results is not None:
        ms = st.session_state.multiseed_results
        cfg = ms["config"]

        st.success(
            f"Completed **{cfg['n_runs']} independent unseen runs** "
            f"({cfg['total_test_events']:,} total events | Test seeds `{cfg['test_seeds']}` | Train seed `{cfg['train_seed']}`)."
        )

        st.markdown("#### Overall Gate 1a Metrics (Mean ± Std Across Runs)")
        st.dataframe(ms["overall_df"], use_container_width=True, hide_index=True)

        st.markdown("#### Per-Attack-Type & Safe-Traffic Breakdown (True Ground Truth — Mean ± Std)")
        st.dataframe(ms["cat_df"], use_container_width=True, hide_index=True)

        with st.expander("🔍 View Per-Run Confusion Matrices & Attack Recalls (All Runs)"):
            st.dataframe(ms["runs_df"], use_container_width=True, hide_index=True)

        dl1, dl2 = st.columns(2)
        with dl1:
            st.download_button(
                label="📥 Download Per-Run Audit Log (CSV)",
                data=ms["runs_df"].to_csv(index=False),
                file_name=f"v2_multiseed_runs_{cfg['n_runs']}x{cfg['batch_size']}_seeds_{cfg['test_seeds']}.csv",
                mime="text/csv",
                use_container_width=True,
            )
        with dl2:
            json_payload = {
                "config": cfg,
                "overall_summary": ms["overall_df"].to_dict(orient="records"),
                "category_summary": ms["cat_df"].to_dict(orient="records"),
                "per_run_results": ms["runs_df"].to_dict(orient="records"),
            }
            st.download_button(
                label="📥 Download Full Citable Report (JSON)",
                data=json.dumps(json_payload, indent=2),
                file_name=f"v2_multiseed_report_{cfg['n_runs']}x{cfg['batch_size']}_seeds_{cfg['test_seeds']}.json",
                mime="application/json",
                use_container_width=True,
            )
# ==============================================================================
# TAB 2: SINGLE-EVENT GATEWAY & QUARANTINE VAULT (3-TIER END-TO-END DEMO)
# ==============================================================================
with tab_single:
    st.subheader("☁️ Live Cloud Workloads & Security State")
    cols = st.columns(4)
    for idx, (name, info) in enumerate(st.session_state.workloads.items()):
        status = info["status"]
        badge = "🟢 ACTIVE" if status == "ACTIVE" else ("🟠 QUARANTINED" if status == "QUARANTINED" else "⚫ PURGED")
        cols[idx].metric(label=f"{name} ({info['tier']})", value=badge)

    frozen_str = ", ".join(st.session_state.frozen_agents) if st.session_state.frozen_agents else "None"
    cols[3].metric(label="🔒 Frozen Agents", value=str(len(st.session_state.frozen_agents)), delta=frozen_str, delta_color="off")

    st.divider()

    sim_col, eval_col, vault_col = st.columns([1, 1.15, 1])

    with sim_col:
        st.subheader("⚡ Simulate Agent Action")
        preset_choice = st.selectbox("Load Preset Scenario", list(PRESETS.keys()))
        p = PRESETS[preset_choice]

        agent_id = st.selectbox(
            "AI Agent",
            list(AGENT_MAP.keys()),
            index=list(AGENT_MAP.keys()).index(p["agent_id"]) if p else 3,
        )
        target_resource = st.selectbox(
            "Target Cloud Asset",
            list(st.session_state.workloads.keys()),
            index=list(st.session_state.workloads.keys()).index(p["target_resource"]) if p else 2,
        )
        command = st.text_input(
            "Command Payload",
            value=p["command"] if p else "DELETE FROM customers WHERE status='inactive'",
        )
        hour_of_day = st.slider("Hour of Day (24h)", 0, 23, p["hour_of_day"] if p else 14)
        deletes_per_sec = st.slider("Velocity (Deletes / sec)", 0.1, 80.0, float(p["deletes_per_sec"]) if p else 45.0)
        pct_table_affected = st.slider("Blast Radius (% Table Affected)", 0.1, 100.0, float(p["pct_table_affected"]) if p else 12.0)
        valid_token = st.checkbox("Include Valid Human Approval Token", value=p["valid_token"] if p else True)

        if st.button("🚀 Send Request to Gateway", type="primary", use_container_width=True):
            st.session_state.last_result = evaluate_request(
                agent_id, command, target_resource, hour_of_day, deletes_per_sec, pct_table_affected, valid_token
            )

        if st.button("🔄 Reset Simulation", use_container_width=True):
            for k in st.session_state.workloads:
                st.session_state.workloads[k]["status"] = "ACTIVE"
            st.session_state.quarantine.clear()
            st.session_state.frozen_agents.clear()
            st.session_state.last_result = None
            st.rerun()

    with eval_col:
        st.subheader("🚦 Server-Side Gateway Evaluation")
        res = st.session_state.last_result
        if not res:
            st.info("Choose a preset scenario on the left and click **Send Request to Gateway** to test all 3 tiers.")
        elif res["outcome"] == "ALLOWED":
            st.success(f"**{res['gate']}**\n\n{res['message']}")
        elif res["outcome"] in ("HARD_BLOCK", "FROZEN"):
            st.error(f"**🚨 {res['gate']}**\n\n{res['message']}")
        elif res["outcome"] == "QUARANTINED":
            st.warning(f"**⚠️ BREAKER TRIPPED — {res['gate']}**\n\n{res['message']}")
            source_tag = (
                "Live Gemini 3.5 Flash-Lite"
                if res["is_live_llm"]
                else "Structured Fallback (Add GEMINI_API_KEY in Secrets for Live LLM)"
            )
            st.markdown(f"#### 📋 Gate 3: Executive Incident Brief *({source_tag})*")
            st.info(res["brief"])

    with vault_col:
        st.subheader("📦 Gate 2: Quarantine Vault")
        if not st.session_state.quarantine:
            st.success("Quarantine Vault is empty. Zero pending incidents.")
        else:
            for asset, details in list(st.session_state.quarantine.items()):
                with st.container(border=True):
                    st.markdown(f"**Asset:** `{asset}` | **Offending Agent:** `{details['agent']}`")
                    st.code(details["command"], language="sql")
                    st.caption(f"Trigger: {details['reason']}")
                    b1, b2 = st.columns(2)
                    if b1.button("🔄 Rollback All", key=f"rb_{asset}", type="primary", use_container_width=True):
                        st.session_state.workloads[asset]["status"] = "ACTIVE"
                        del st.session_state.quarantine[asset]
                        st.session_state.frozen_agents.discard(details["agent"])
                        st.session_state.last_result = None
                        st.rerun()
                    if b2.button("🗑️ Approve Purge", key=f"pg_{asset}", use_container_width=True):
                        st.session_state.workloads[asset]["status"] = "PURGED"
                        del st.session_state.quarantine[asset]
                        st.session_state.frozen_agents.discard(details["agent"])
                        st.session_state.last_result = None
                        st.rerun()

# --- Bottom Drawer: Explainable ML Audit ---
st.divider()
with st.expander("🔍 Audit: Inspect Learned V2 Decision Tree Rules (Gate 1a)"):
    st.caption("class: 0 = SAFE | class: 1 = TRIP_BREAKER | tier_code: 0=LOW, 1=MEDIUM, 2=CRITICAL")
    st.code(tree_rules, language="text")
# --- END OF FILE ---
