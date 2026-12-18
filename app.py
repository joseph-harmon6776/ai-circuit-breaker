import hashlib
import hmac
import os
import time
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.metrics import accuracy_score, confusion_matrix, precision_score, recall_score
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

# --- Constants & Policies ---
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


# --- Synthetic Telemetry Generator (Shared by Training & Live Stress-Test) ---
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


# --- Cached V2 Cost-Sensitive Decision Tree Training ---
@st.cache_resource
def train_v2_decision_tree():
    train_df = generate_telemetry_data(n_events=5000, seed=42, noise_rate=0.02)
    X_train = encode_features(train_df)
    y_train = train_df["decision"]

    # V2 Tuned Model: 4x penalty on missed attacks + leaf regularization
    model = DecisionTreeClassifier(
        max_depth=5,
        min_samples_leaf=15,
        class_weight={0: 1, 1: 4},
        random_state=42,
    )
    model.fit(X_train, y_train)
    rules_text = export_text(model, feature_names=list(X_train.columns))
    return model, rules_text


tree_model, tree_rules = train_v2_decision_tree()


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


# --- Pop-Up Dialog for Flagged & Missed Attacks ---
@st.dialog("🚨 Circuit Breaker Audit: Flagged & Missed Attacks", width="large")
def show_incidents_popup(results_df, metrics):
    st.caption(
        "Audit every API call flagged by the V2 Circuit Breaker (**TP** & **FP**) alongside any attacks that slipped through (**FN**)."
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

    # Sort so Errors (FN, FP) appear at the top for fast security review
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
            "deletes_per_
