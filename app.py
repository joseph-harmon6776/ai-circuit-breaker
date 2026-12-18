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

# --- Clean Light Theme (White Background + Grey Buttons) ---
st.markdown(
    """
    <style>
        /* Force white background and dark text across main app & header */
        .stApp, [data-testid="stAppViewContainer"], [data-testid="stHeader"] {
            background-color: #FFFFFF !important;
            color: #1F2937 !important;
        }
        [data-testid="stSidebar"] {
            background-color: #F8FAFC !important;
            color: #1F2937 !important;
        }
        h1, h2, h3, h4, h5, h6, p, label, .stMarkdown, .stCaption {
            color: #1F2937 !important;
        }
        [data-testid="stMetricValue"], [data-testid="stMetricLabel"] {
            color: #111827 !important;
        }

        /* Standard Buttons: Soft Grey */
        div.stButton > button {
            background-color: #E5E7EB !important;
            color: #111827 !important;
            border: 1px solid #9CA3AF !important;
            border-radius: 6px !important;
            font-weight: 500 !important;
        }
        div.stButton > button:hover {
            background-color: #D1D5DB !important;
            border-color: #6B7280 !important;
            color: #111827 !important;
        }

        /* Primary Action Buttons: Darker Slate Grey for clear hierarchy */
        div.stButton > button[kind="primary"] {
            background-color: #6B7280 !important;
            color: #FFFFFF !important;
            border: 1px solid #4B5563 !important;
        }
        div.stButton > button[kind="primary"]:hover {
            background-color: #4B5563 !important;
            border-color: #374151 !important;
            color: #FFFFFF !important;
        }
        div.stButton > button:disabled {
            background-color: #F3F4F6 !important;
            color: #9CA3AF !important;
            border-color: #E5E7EB !important;
        }

        /* Tabs & Dividers */
        button[data-baseweb="tab"] {
            color: #374151 !important;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #111827 !important;
            border-bottom-color: #4B5563 !important;
        }
    </style>
    """,
    unsafe_allow_html=True,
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
            "deletes_per_sec": round(float(rng.uniform(4.0,
