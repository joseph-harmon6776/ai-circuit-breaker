# 🛡️ AI Circuit Breaker: Machine-Speed Cloud Data Protection

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://ai-circuit-breaker.streamlit.app)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![scikit-learn](https://img.shields.io/badge/ML-scikit--learn-F7931E?logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![Gemini](https://img.shields.io/badge/GenAI-Gemini%203.5%20Flash--Lite-4285F4?logo=google&logoColor=white)](https://ai.google.dev/)

**👉 [Launch the Interactive Dashboard](https://ai-circuit-breaker.streamlit.app)**

An interactive security gateway prototype that stops autonomous AI agents from executing unauthorized, runaway, or catastrophic cloud deletions—combining **deterministic security controls**, **millisecond classical ML**, and **post-containment Generative AI**.

---

## 🎯 The Problem

As enterprises give AI agents tool-calling access to cloud databases and infrastructure, traditional human-speed guardrails break down:
* **Machine-speed mistakes:** A misconfigured or hallucinating agent can delete thousands of records in seconds.
* **Why not use an LLM as the firewall?** LLMs are too slow (hundreds of milliseconds to seconds) and too probabilistic to sit in the hot path of a split-second safety decision.

---

## 🏗️ 3-Tier Hybrid AI Architecture

Instead of relying on a single layer, the AI Circuit Breaker matches the right technology to each stage of defense:

```text
Incoming Agent Request
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ GATE 0: Deterministic Security (Code)                    │
│ • Server-side RBAC policy enforcement                    │
│ • HMAC-SHA256 out-of-band human approval token check     │
└───────────────────────────┬──────────────────────────────┘
                            │ (Pass)
                            ▼
┌──────────────────────────────────────────────────────────┐
│ GATE 1: Real-Time Anomaly & Pattern Check (~1–2 ms)      │
│ • Gate 1a/1b (Classical ML): Explainable Decision Tree   │
│   analyzes velocity (deletes/sec), blast radius (%),     │
│   resource tier, and time of day                         │
│ • Gate 1b (Hard Rules): Instant block on catastrophic    │
│   patterns (DROP TABLE, TRUNCATE, DELETE *, rm -rf)      │
└───────────────────────────┬──────────────────────────────┘
                            │ (Breaker Tripped)
                            ▼
┌──────────────────────────────────────────────────────────┐
│ GATE 2: Quarantine Vault (Air Gap)                       │
│ • Moves target asset to immutable soft-delete hold       │
│ • Freezes offending agent token immediately              │
│ • Zero data loss; awaits [Rollback All] or [Approve]     │
└───────────────────────────┬──────────────────────────────┘
                            │ (After Containment)
                            ▼
┌──────────────────────────────────────────────────────────┐
│ GATE 3: Executive Incident Brief (Generative AI)         │
│ • Gemini 3.5 Flash-Lite translates raw telemetry into a  │
│   plain-English 3-sentence summary & action guide        │
│ • Graceful structured fallback if no API key is present  │
└──────────────────────────────────────────────────────────┘
```

### Why Explainable Classical ML?
Using a `scikit-learn` Decision Tree (`max_depth=4`) in Gate 1 means security and compliance teams can inspect the exact `IF / ELSE` decision boundaries directly in the dashboard's **Audit Drawer** rather than trusting a black box.

---

## 🧪 Built-In Simulation Scenarios

Open the [live app](https://ai-circuit-breaker.streamlit.app) and test all four presets from the sidebar (or adjust the velocity and blast-radius sliders manually):
![Dashboard Screenshot](Dashboard Screenshot.png)

1. **Normal 2 AM Maintenance (`Safe`)** — `cleanup-cron` deletes expired rows from a `LOW` tier cache within normal velocity/blast-radius baselines → **Allowed**.
2. **Bypass Approval Gate (`Caught at Gate 0`)** — `analytics-agent` attempts to delete a `MEDIUM` tier asset with a spoofed approval token → **Hard Block & Agent Frozen**.
3. **Runaway Velocity Spike (`Caught by Decision Tree`)** — Authorized `admin-agent` spikes to 45 deletes/sec on `prod_customer_db` → **Tripped in ~1–2 ms → Quarantined + Gemini Brief**.
4. **Catastrophic Command (`Caught at Gate 1b`)** — Single `DROP TABLE prod_customer_db` payload (low velocity, 100% blast radius) → **Blocked by Hard Rule → Quarantined + Gemini Brief**.

---

## 🛠️ Tech Stack

* **Frontend / Hosting:** Streamlit & Streamlit Community Cloud
* **Classical ML:** `scikit-learn` (`DecisionTreeClassifier`), `pandas`, `numpy`
* **Generative AI:** Google GenAI SDK (`gemini-3.5-flash-lite`)
* **Security Primitives:** Python `hmac` / `hashlib` (SHA-256 token verification)

---

## 💻 Run Locally

```bash
git clone [https://github.com/joseph-harmon6776/ai-circuit-breaker.git](https://github.com/joseph-harmon6776/ai-circuit-breaker.git)
cd ai-circuit-breaker
pip install -r requirements.txt
streamlit run app.py
```

### Optional: Enable Live Gemini Incident Briefs
Never hardcode API keys in source files. Set `GEMINI_API_KEY` as an environment variable locally (or in Streamlit Cloud under **Settings → Secrets**):

```toml
GEMINI_API_KEY = "your-api-key-here"
```

*If no key is provided, Gate 3 automatically falls back to a structured incident summary so the app remains fully functional.*
