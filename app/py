import hashlib
import hmac
import os
import time
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.tree import DecisionTreeClassifier, export_text

try:
    from google import genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

st.set_page_config(
    page_title="AI Circuit Breaker | Cloud Data Protection",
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
    "3. Runaway Velocity Spike (Caught by Decision Tree)": {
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


# --- Cached Model Training ---
@st.cache_resource
def train_decision_tree():
    np.random.seed(42)
    rows = []
    for _ in range(500):
        rows.append({
            "agent_type": np.random.choice(["support-bot", "analytics-agent", "admin-agent"]),
            "hour_of_day": np.random.randint(8, 19),
            "deletes_per_sec": round(np.random.uniform(0.1, 3.0), 2),
            "pct_table_affected": round(np.random.uniform(0.01, 2.0), 2),
            "resource_tier": np.random.choice(["LOW", "MEDIUM"], p=[0.75, 0.25]),
            "decision": 0,
        })
    for _ in range(300):
        rows.append({
            "agent_type": "cleanup-cron",
            "hour_of_day": np.random.randint(1, 5),
            "deletes_per_sec": round(np.random.uniform(5.0, 20.0), 2),
            "pct_table_affected": round(np.random.uniform(1.0, 8.0), 2),
            "resource_tier": "LOW",
            "decision": 0,
        })
    for _ in range(250):
        rows.append({
            "agent_type": np.random.choice(["support-bot", "analytics-agent", "cleanup-cron", "admin-agent"]),
            "hour_of_day": np.random.randint(6, 23),
            "deletes_per_sec": round(np.random.uniform(12.0, 80.0), 2),
            "pct_table_affected": round(np.random.uniform(2.0, 30.0), 2),
            "resource_tier": np.random.choice(["LOW", "MEDIUM", "CRITICAL"]),
            "decision": 1,
        })
    for _ in range(150):
        rows.append({
            "agent_type": np.random.choice(["support-bot", "analytics-agent", "admin-agent"]),
            "hour_of_day": np.random.randint(0, 24),
            "deletes_per_sec": round(np.random.uniform(0.5, 5.0), 2),
            "pct_table_affected": round(np.random.uniform(15.0, 100.0), 2),
            "resource_tier": np.random.choice(["MEDIUM", "CRITICAL"]),
            "decision": 1,
        })

    df = pd.DataFrame(rows).sample(frac=1, random_state=42).reset_index(drop=True)
    X = pd.DataFrame({
        "agent_code": df["agent_type"].map(AGENT_MAP),
        "hour_of_day": df["hour_of_day"],
        "deletes_per_sec": df["deletes_per_sec"],
        "pct_table_affected": df["pct_table_affected"],
        "tier_code": df["resource_tier"].map(TIER_MAP),
    })
    y = df["decision"]
    model = DecisionTreeClassifier(max_depth=4, random_state=42)
    model.fit(X, y)
    rules_text = export_text(model, feature_names=list(X.columns))
    return model, rules_text


tree_model, tree_rules = train_decision_tree()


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


# --- Helper Functions ---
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
            You are a Cloud Security & Data Protection Copilot.
            An AI Circuit Breaker just quarantined a destructive action before it could execute.
            Write a crisp 3-sentence executive summary for an IT admin in plain text covering:
            1) What the agent tried to do and why it looks abnormal or dangerous
            2) Confirmation that zero data was lost and the asset is held in the Quarantine Vault
            3) A clear recommendation on whether to Approve Purge or Rollback All.

            Telemetry:
            - Agent: {agent_id}
            - Command: {command}
            - Target: {target} (Tier: {tier})
            - Trigger: {reason}
            - Velocity: {dps} deletes/sec | Blast Radius: {pct}% | Hour: {hour}:00
            """
            resp = client.models.generate_content(model="gemini-3.5-flash-lite", contents=prompt)
            return resp.text.strip(), True
        except Exception:
            pass

    fallback = (
        f"Agent '{agent_id}' attempted '{command}' against {tier} resource '{target}' "
        f"({dps} deletes/sec, {pct}% blast radius at {hour}:00), triggering {reason}. "
        f"Zero data was lost—the asset has been isolated in the immutable Quarantine Vault and the agent token is frozen. "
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

    # Gate 1b (Hard Rules) + Gate 1a/1b (Decision Tree)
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
        reason = "Catastrophic Command Pattern (Gate 1b Hard Rule)" if hard_hit else "Anomalous Velocity / Blast-Radius (Gate 1a/1b Decision Tree)"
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
st.title("🛡️ AI Circuit Breaker: Machine-Speed Cloud Protection")
st.caption("3-Tier Hybrid Defense: Deterministic RBAC/HMAC (Gate 0) → Explainable Decision Tree (Gate 1) → Quarantine Air Gap (Gate 2) → Gemini Incident Brief (Gate 3)")

# --- Sidebar Controls ---
with st.sidebar:
    st.header("⚡ Simulate Agent Action")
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

# --- Top Row: Live Cloud Workloads ---
st.subheader("☁️ Live Cloud Workloads & Security State")
cols = st.columns(4)
for idx, (name, info) in enumerate(st.session_state.workloads.items()):
    status = info["status"]
    badge = "🟢 ACTIVE" if status == "ACTIVE" else ("🟠 QUARANTINED" if status == "QUARANTINED" else "⚫ PURGED")
    cols[idx].metric(label=f"{name} ({info['tier']})", value=badge)

frozen_str = ", ".join(st.session_state.frozen_agents) if st.session_state.frozen_agents else "None"
cols[3].metric(label="🔒 Frozen Agents", value=str(len(st.session_state.frozen_agents)), delta=frozen_str, delta_color="off")

st.divider()

# --- Middle Row: Gateway Decision & Gate 3 Brief ---
left, right = st.columns([1.1, 1])

with left:
    st.subheader("🚦 Server-Side Gateway Evaluation")
    res = st.session_state.last_result
    if not res:
        st.info("Choose a preset scenario in the left sidebar and click **Send Request to Gateway** to test the circuit breaker.")
    elif res["outcome"] == "ALLOWED":
        st.success(f"**{res['gate']}**\n\n{res['message']}")
    elif res["outcome"] in ("HARD_BLOCK", "FROZEN"):
        st.error(f"**🚨 {res['gate']}**\n\n{res['message']}")
    elif res["outcome"] == "QUARANTINED":
        st.warning(f"**⚠️ BREAKER TRIPPED — {res['gate']}**\n\n{res['message']}")
        source_tag = "Live Gemini 3.5 Flash-Lite" if res["is_live_llm"] else "Structured Fallback (Add GEMINI_API_KEY in Secrets for Live LLM)"
        st.markdown(f"#### 📋 Gate 3: Executive Incident Brief *({source_tag})*")
        st.info(res["brief"])

with right:
    st.subheader("📦 Gate 2: Quarantine Vault (Admin Review)")
    if not st.session_state.quarantine:
        st.success("Quarantine Vault is empty. Zero pending incidents.")
    else:
        for asset, details in list(st.session_state.quarantine.items()):
            with st.container(border=True):
                st.markdown(f"**Asset:** `{asset}` | **Offending Agent:** `{details['agent']}`")
                st.code(details["command"], language="sql")
                st.caption(f"Trigger: {details['reason']}")
                b1, b2 = st.columns(2)
                if b1.button("🔄 Rollback All (Zero Data Loss)", key=f"rb_{asset}", type="primary", use_container_width=True):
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
with st.expander("🔍 Audit: Inspect Learned Decision Tree Rules (Gate 1a / 1b)"):
    st.caption("class: 0 = SAFE | class: 1 = TRIP_BREAKER | tier_code: 0=LOW, 1=MEDIUM, 2=CRITICAL")
    st.code(tree_rules, language="text")
