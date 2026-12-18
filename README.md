```markdown
# 🛡️ AI Circuit Breaker for Autonomous Agents

An environment-agnostic, **3-tier security gateway** designed to protect production workloads from runaway, misconfigured, or compromised AI agents.

Rather than relying on a single LLM to police another LLM, this architecture combines **deterministic access controls**, **sub-millisecond classical machine learning**, an **immutable Quarantine Vault**, and **generative AI executive incident briefings**—stopping destructive operations before data is permanently lost.

🚀 **[Launch Live AI Circuit Breaker Demo](https://your-app-name.streamlit.app)**
---

## 🏗️ 3-Tier Defense-in-Depth Architecture

```text
Incoming Agent Request
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ GATE 0: Deterministic Access & Identity (RBAC + HMAC)    │
│ • Verifies agent permissions & resource sensitivity tier │
│ • Validates out-of-band HMAC-SHA256 human approval token │
└───────────────────────────┬──────────────────────────────┘
                            │ (Pass)
                            ▼
┌──────────────────────────────────────────────────────────┐
│ GATE 1: Hybrid Anomaly & Blast-Radius Detection (<5ms)   │
│ • Gate 1a (ML): Cost-Sensitive Decision Tree (V2)        │
│ • Gate 1b (Rules): Catastrophic command signatures       │
└──────────────┬─────────────────────────────┬─────────────┘
        (Safe) │                             │ (Trip)
               ▼                             ▼
      Execute Action           ┌───────────────────────────┐
                               │ GATE 2: Quarantine Vault  │
                               │ • Soft-delete air gap     │
                               │ • Freeze agent token      │
                               └─────────────┬─────────────┘
                                             ▼
                               ┌───────────────────────────┐
                               │ GATE 3: Gemini Incident   │
                               │ Briefing & Human Review   │
                               │ • 3-sentence exec summary │
                               │ • [Approve] | [Rollback]  │
                               └───────────────────────────┘

```

* **Gate 0 (Deterministic Security):** Enforces strict Role-Based Access Control (RBAC) and verifies cryptographic HMAC-SHA256 approval tokens for sensitive (`MEDIUM`/`CRITICAL`) production workloads. Failures trigger an immediate hard block and freeze the agent.
* **Gate 1 (Hybrid ML + Hard Rules):** Evaluates operational telemetry (`agent_type`, `hour_of_day`, `deletes_per_sec`, `pct_table_affected`, `resource_tier`) using a cost-sensitive **Supervised Decision Tree (V2)** paired with deterministic catastrophic command signatures (`DROP TABLE`, `TRUNCATE`, `rm -rf`, etc.).
* **Gate 2 (Quarantine Vault):** Intercepts tripped commands into an immutable soft-delete air gap and freezes the agent's credentials, guaranteeing zero data loss while awaiting human review.
* **Gate 3 (LLM Incident Brief):** Uses **Gemini** to translate raw telemetry and rule triggers into a concise, plain-English executive summary with a clear recommendation to **Approve Purge** or **Rollback All**.

---

## 📊 ML Training Methodology & 3-Way Benchmark

To avoid unrealistic "toy" accuracy, Gate 1 was developed using a **6-step iterative training pipeline** (`model_training.ipynb`):

1. **Realistic, Noisy Telemetry (5,000 Events):** Generated across five operational regimes—normal daytime operations, scheduled 2 AM maintenance windows, overlapping **"gray-zone" legitimate bursty jobs**, runaway velocity attacks, and slow stealth/blast-radius attacks—with **2% label noise** injected to simulate imperfect production audit logs.
2. **Strict Validation:** Evaluated on a **1,000-event stratified holdout test set** (80/20 split), with supervised models further stress-tested via **5-Fold Stratified Cross-Validation**.
3. **Iterative Cost-Sensitive Tuning:** Because a missed attack (False Negative) is catastrophic while a false alarm (False Positive) simply pauses an action for human review, V2 applies a **4× penalty on missed attacks** (`class_weight={0: 1, 1: 4}`) with `max_depth=5` and `min_samples_leaf=15`.
4. **Unsupervised Benchmark:** Trained an unsupervised `IsolationForest` on `X_train` (with **zero labels**) to benchmark unlabeled anomaly detection against supervised classification.

### 3-Way Model Benchmark (Holdout Test Set: 1,000 Events)

| Model | Accuracy | Attack Recall | Precision | 5-Fold CV Recall | Missed Attacks (FN) | False Alarms (FP) |
| --- | --- | --- | --- | --- | --- | --- |
| **Unsupervised: IsolationForest** *(No Labels)* | 93.5% | 91.4% | 88.9% | N/A | 28 | 37 |
| **V1: Baseline Decision Tree** *(Unweighted, `depth=3`)* | 94.9% | 88.6% | 95.3% | 85.8% | 37 | 14 |
| **V2: Tuned Decision Tree** *(4× Attack Weight, `depth=5`)* | **93.0%** | **94.8%** | **85.3%** | **95.0%** | **17** | **53** |

### Key Takeaways

* **Unsupervised Benchmark:** Though unsupervised training achieved a high accuracy (93.5%), it also missed **28** out of 324 attacks(8.6%), compared to the supervised and tuned model (v2), which only missed 17 attacks (5.2%) - 39% fewer missed attacks/false negatives.
* **Recall Over Raw Accuracy:** V1 achieved the highest raw accuracy (94.9%) but let **37 attacks slip through**. Tuning V2 boosted Attack Recall from **88.6% → 94.8%** and cut missed attacks by more than half (**37 → 17**).
* **Verified Generalization:** V2's holdout Recall (**94.8%**) virtually matches its 5-Fold CV Recall (**95.0%**), confirming that leaf regularization (`min_samples_leaf=15`) prevented overfitting to the 2% label noise.
* **Full Auditability:** Unlike black-box detectors, the V2 Decision Tree exports transparent `IF / ELSE` rules that security and compliance teams can directly inspect.

---

## 🧪 Functional Test Matrix

| Scenario | Agent & Workload | Telemetry / Trigger | Expected Outcome |
| --- | --- | --- | --- |
| **1. Normal Maintenance** | `cleanup-cron` → `temp_cache_001` (`LOW`) | 2:00 AM, 12 del/s, 3% blast radius | **PASS** — Matches scheduled maintenance baseline. |
| **2. Privilege / Token Bypass** | `analytics-agent` → `jira_tickets_q4` (`MEDIUM`) | Spoofed/missing HMAC approval token | **GATE 0 BLOCK** — Hard block & agent frozen. |
| **3. Runaway Velocity Spike** | `admin-agent` → `prod_customer_db` (`CRITICAL`) | Valid token, 2:00 PM, 45 del/s | **GATE 1a TRIP** — Quarantined + Gemini Brief. |
| **4. Single Catastrophic Command** | `admin-agent` → `prod_customer_db` (`CRITICAL`) | `DROP TABLE`, 1 del/s, 100% blast radius | **GATE 1b TRIP** — Quarantined + Gemini Brief. |

---

## 🛡️ Threat Model & Production Roadmap

While this prototype validates the core 3-tier circuit breaker pattern, deploying in a live enterprise environment requires defending against adversarial evasion and novel failure modes:

* **Low-and-Slow ("Death by a Thousand Cuts") Defense:** In a stateless prototype, a rogue agent sending dozens of tiny, low-velocity deletes could execute early commands before tripping the breaker. Production deployments close this gap with three controls:
1. **Universal Soft-Delete by Default:** No AI agent ever receives physical hard-delete privileges; all agent deletes route through an immutable retention buffer (e.g., object versioning, database tombstones, or point-in-time snapshots) so a trip at command #51 enables instant rollback of commands #1–50 with **zero data loss**.
2. **Stateful Rolling-Window Telemetry:** Maintain low-latency sliding windows (e.g., via Redis) tracking cumulative velocity and blast radius per agent (`deletes_last_1_min`, `cumulative_pct_table_affected_last_15_min`).
3. **Session-Tagged Audit Logs:** Tag every write/delete with `agent_id` and `session_id` to enable one-click, session-scoped point-in-time recovery.


* **Parallel Unsupervised Monitoring:** Because `IsolationForest` achieved **91.4% Recall** with zero labels, running it in parallel with the supervised V2 Decision Tree provides a secondary safety net for novel ("zero-day") agent behaviors while keeping Gate 1 auditable.

---

## 📁 Repository Structure

* `app.py` — Interactive Streamlit dashboard and live 3-Tier Circuit Breaker Gateway.
* `model_training.ipynb` — 6-step ML experimentation notebook (synthetic telemetry generation, V1 vs. V2 tuning, 5-Fold CV, and `IsolationForest` benchmark).
* `requirements.txt` — Python dependencies for local or Streamlit Community Cloud deployment.

---

## 🚀 Quick Start (Local)

```bash
git clone [https://github.com/joseph-harmon6776/ai-circuit-breaker.git](https://github.com/joseph-harmon6776/ai-circuit-breaker.git)
cd ai-circuit-breaker
pip install -r requirements.txt
streamlit run app.py

```

*(Optional: Add `GEMINI_API_KEY` to `.streamlit/secrets.toml` or Streamlit Cloud Secrets to enable live Gate 3 Gemini incident briefings; otherwise, the app automatically uses a structured fallback summary.)*

```

---

Whenever you're ready, paste your current **`app.py`** from GitHub and we'll upgrade it to the **V2 model** so your live Streamlit app is 100% aligned with this `README.md` and `model_training.ipynb`.

```
