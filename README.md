![AI Circuit Breaker](logo_wide.jpeg)

## **Companion Repository for the White Paper:**  
### *Stopping Rogue and Compromised AI Agents: A 3-Tier Circuit Breaker Architecture for Machine-Speed Data Protection*

**Author:** Joseph Harmon (MIT xPRO Capstone, December 2026)

**Live Demo:** [Launch Interactive POC App](https://ai-circuit-breaker.streamlit.app/) 

Rather than relying on a single LLM to police another LLM, this proof-of-concept architecture combines **deterministic access controls**, **sub-millisecond classical machine learning**, an **immutable Quarantine Vault**, and **asynchronous generative AI incident briefings**—intercepting destructive operations before data is permanently lost.

---

## 🏗️ 3-Tier Defense-in-Depth Architecture

![Circuit Breaker Architecture](circuit_breaker.png)

The gateway operates across **three tiers spanning four gates**:

- **Tier 1 — Prevent (`Gate 0`: Deterministic RBAC & HMAC Approval):** Enforces scoped Role-Based Access Control (RBAC) per agent identity and verifies out-of-band cryptographic HMAC-SHA256 human approval tokens for `MEDIUM` and `CRITICAL` assets. Any violation immediately blocks the call and adds the agent to a server-side frozen-agent registry.
- **Tier 2 — Detect & Block (`Gate 1`: Hybrid ML + Hard Rules):** Scores behavioral and syntactic risk in under a millisecond:
  - **`Gate 1a` (Explainable V2 Decision Tree):** Evaluates live telemetry (`agent_code`, `hour_of_day`, `deletes_per_sec`, `pct_table_affected`, `tier_code`) using a cost-sensitive `scikit-learn` Decision Tree to catch anomalous deletion bursts and slow-stealth wipes.
  - **`Gate 1b` (Catastrophic Hard Rules):** Deterministic regex filter that immediately trips on irreversible bulk-destruction signatures (`DROP TABLE`, `DROP DATABASE`, `TRUNCATE`, `DELETE *`, `rm -rf`), regardless of velocity.
- **Tier 3 — Contain & Explain (`Gate 2` & `Gate 3`):**
  - **`Gate 2` (Immutable Quarantine Vault):** Diverts tripped targets into an isolated 24–72 hour soft-delete hold outside the agent's credential plane and freezes the agent's credentials across workloads, leaving final resolution (**Rollback All** or **Approve Purge**) to a human administrator.
  - **`Gate 3` (Asynchronous LLM Incident Brief):** Runs strictly outside the synchronous blocking path, calling **Gemini** (with a deterministic rule-based fallback if the API is unavailable) to summarize deterministic system telemetry into a concise three-sentence executive brief with a clear action recommendation.

---

## 📊 Empirical Validation & Benchmarks

> **Scope note:** All accuracy and recall figures below reflect proof-of-concept evaluations of **Gate 1a in isolation** on synthetic telemetry—before Gate 0 (RBAC/HMAC) and Gate 1b (catastrophic hard rules) are applied.

### 1. Fixed Holdout Benchmark (1,000 Events, 2% Injected Label Noise)

Developed in a **6-step iterative training pipeline** (`model_training.ipynb`) trained on **5,000 synthetic events** spanning normal daytime operations, scheduled 2 AM maintenance, intentionally overlapping **"gray-zone" bursty jobs**, runaway velocity spikes, and slow-stealth blast-radius attacks (evaluated on a strict 80/20 stratified holdout split containing 326 noisy-labeled attacks / 320 true pre-noise attacks, plus 5-Fold Stratified Cross-Validation):

| Model | Accuracy | Attack Recall | Precision | F1 Score | False Positive Rate | 5-Fold CV Recall | Missed Attacks (FN) | False Alarms (FP) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Unsupervised: IsolationForest** *(No Labels)* | 93.5% | 91.4% | 88.9% | 90.2% | 5.5% | N/A | 28 | 37 |
| **V1: Baseline Decision Tree** *(Unweighted, `depth=3`)* | 94.9% | 88.6% | 95.3% | 91.9% | 2.1% | 85.8% | 37 | 14 |
| **V2: Tuned Decision Tree** *(4× Attack Weight, `depth=5`, `min_samples_leaf=15`)* | **93.0%** | **94.8%** | **85.3%** | **89.8%** | **7.9%** | **95.0%** | **17** | **53** |

**Key Holdout Takeaways:**

- **98.1% True Attack Recall (Pre-Noise Ground Truth):** Auditing V2's 17 reported false negatives revealed that **11 of 17 (64.7%) were legitimate safe operations mislabeled by the 2% label noise**. Against true pre-noise labels, V2 caught **314 of 320 real attacks (98.1%)**—including **100.0% of Slow Stealth / Blast-Radius attacks (143/143)** and **96.6% of Runaway Velocity attacks (171/177)**.
- **Supervised Cost-Sensitive Tuning Beats Unsupervised & Baseline:** V2 reduced missed attacks by **54% vs. V1** (`37 → 17`) and **39% vs. IsolationForest** (`28 → 17` out of 326 noisy-labeled attacks, cutting the miss rate from 8.6% to 5.2%).
- **Explicit Precision Trade-Off:** Higher recall increased false alarms from 14 (2.1% FPR) to 53 (7.9% FPR), with **80% of true false alarms (37 of 46)** concentrated in the overlapping Gray-Zone Bursty Jobs cohort—routing safely to Gate 2 Quarantine for human review rather than losing data.
- **Verified Generalization & Auditability:** Holdout recall (**94.8%**) closely matches 5-Fold CV recall (**95.0%**), and the pruned V2 tree exports to four transparent `IF / ELSE` rules (e.g., trip if `pct_table_affected > 11.97%`, or `4.87%–11.97%` on `MEDIUM`/`CRITICAL`, or `deletes_per_sec > 24.34` below `4.87%`).

### 2. Multi-Seed Stability Benchmark (50 Runs × 1,000 Events = 50,000 Unseen Events)

Evaluated across 50 independent unseen test seeds (`1000–1049`) on the 4-attack-vector prototype generator (2% test label noise):

- **Overall Stability (Noisy Test Labels):** **93.97% ± 0.93% recall**, **95.29% ± 1.11% precision**, **96.50% ± 0.41% accuracy**, **94.62% ± 0.63% F1**, and **2.26% ± 0.53% FPR**.
- **Pre-Noise Vector Breakdown:** **98.05% true recall** overall—catching **100.00% ± 0.00%** of **Slow Burn** (4,500/4,500) and **Catastrophic Wipe** (2,500/2,500) attacks, **98.70% ± 0.98%** of **Fast Delete** spikes, and **92.20% ± 3.68%** of **Rogue Agent Off-Hours Abuse** (where Gate 0 RBAC/HMAC deterministically blocks unauthorized off-hours targets), with **zero false alarms** across 21,000 Normal Daytime Ops and 8,000 2 AM Maintenance events.

### 3. Inline Gateway Latency Benchmark (10,000 Single-Request Runs)

Timed via `time.perf_counter()` on standard CPU hardware (in-process execution, excluding network round-trip latency):

| Pipeline Stage | Median (µs) | p95 (µs) | p99 (µs) |
| --- | --- | --- | --- |
| **Gate 0: RBAC Lookup** | 0.2 | 0.2 | 0.4 |
| **Gate 0: HMAC-SHA256 Verify** | 3.9 | 6.3 | 12.4 |
| **Gate 1b: Hard-Rule Regex** | 3.2 | 3.4 | 8.3 |
| **Gate 1a: Tree Inference (1 row, `scikit-learn`)** | 147.3 | 272.4 | 330.3 |
| **Gate 1a: Tree Traversal Only (raw logic)** | 5.0 | 5.8 | 14.1 |
| **FULL INLINE PATH (Gate 0 + Gate 1)** | **262.0** | **373.7** | **538.5** |

- **Sub-Millisecond Enforcement:** Full synchronous blocking executes in **0.26 ms median** (**0.54 ms at p99**).
- **Clear Path to Microsecond Scale:** ~97% of ML latency is Python/`scikit-learn` wrapper overhead (`147.3 µs` vs. `5.0 µs` raw tree traversal), making native Go/Rust rule compilation straightforward.

---

## 🧪 Functional Test Matrix

| Scenario | Agent & Workload | Telemetry / Trigger | Expected Outcome |
| --- | --- | --- | --- |
| **1. Normal Maintenance** | `cleanup-cron` → `temp_cache_001` (`LOW`) | 2:00 AM, 12 del/s, 3% blast radius | **PASS** — Matches scheduled maintenance baseline. |
| **2. Privilege / Token Bypass** | `analytics-agent` → `jira_tickets_q4` (`MEDIUM`) | Spoofed/missing HMAC approval token | **GATE 0 BLOCK** — Hard block & agent frozen. |
| **3. Runaway Velocity Spike** | `admin-agent` → `prod_customer_db` (`CRITICAL`) | Valid token, 2:00 PM, 45 del/s | **GATE 1a TRIP** — Quarantined + Async Gemini Brief. |
| **4. Single Catastrophic Command** | `admin-agent` → `prod_customer_db` (`CRITICAL`) | `DROP TABLE`, 1 del/s, 100% blast radius | **GATE 1b TRIP** — Quarantined + Async Gemini Brief. |

---

## 🗺️ Development Roadmap & Future Work

Because this repository is an early-stage proof of concept validated on synthetic telemetry, further development is scoped into four prototype-to-pilot stages and five technical extensions:

### Iterative Development Roadmap

1. **Stage 1 — End-to-End Detection & Sensitivity Validation:** Complement the completed full-path latency benchmark with joint multi-gate accuracy/FPR testing (`Gate 0 + Gate 1b + Gate 1a` active together) and a controlled class-weight ablation sweep (`1×`, `2×`, `4×`, `8×` at fixed depth/leaf limits).
2. **Stage 2 — Live Sandbox Telemetry (Shadow Mode):** Deploy in observe-only Shadow Mode against controlled development agent workloads and public cloud-audit benchmarks to replace synthetic distributions and measure true false-alarm reviewer load.
3. **Stage 3 — Real Infrastructure Integration:** Implement the gateway as a functional server-side MCP proxy / database middleware with out-of-band HMAC-SHA256 issuance, scoped per-agent credentials, and cloud-native immutability primitives (e.g., AWS S3 Object Lock or staging soft-delete locks).
4. **Stage 4 — Human-in-the-Loop Retraining Pipeline:** Feed verified Gate 2 administrator decisions (**Rollback All** / **Approve Purge**) back into scheduled retraining to adapt to workload drift and reduce gray-zone false alarms.

### Prioritized Technical Extensions

- **Stateful Rolling-Window Telemetry:** Track sliding 5-minute, 1-hour, and 24-hour cumulative blast-radius counters per agent to eliminate patient low-and-slow evasion below single-call thresholds (`<= 4.87%` table share and `<= 24.34 del/sec`).
- **AST-Level Command Parsing at Gate 1b:** Pair static regex rules with SQL/API Abstract Syntax Tree (AST) parsers to catch obfuscated queries, stored procedures, and ORM deletion loops.
- **Beyond Deletions — Exfiltration & Anomalous Writes:** Extend behavioral circuit breaking to abnormal read volumes, external egress destinations (EchoLeak-class prompt injection), and unauthorized high-impact writes.
- **Native Compiled Gateway Execution:** Export learned V2 split thresholds directly into Go or Rust middleware to collapse ML inference from ~147 µs to under 10 µs.
- **Privacy-Preserving Gate 3 Summarization:** Add automated PII/payload redaction and VPC-hosted or local small language model support so sensitive telemetry stays inside the trust boundary.

---

## 📁 Repository Structure

- `model_training.ipynb` — Formal 6-step ML experimentation notebook (5,000-event synthetic telemetry generator, V1 vs. V2 tuning, 5-Fold CV, `IsolationForest` benchmark, and rule export).
- `app.py` — Interactive two-tab Streamlit reference prototype (Tab 1: Gate 1a Simulator & Multi-Seed Benchmark Harness; Tab 2: End-to-End 3-Tier Gateway & Quarantine Console).
- `circuit_breaker.png` — 3-Tier AI Circuit Breaker architecture diagram (Figure 1 in the white paper).
- `requirements.txt` — Python dependencies for local or Streamlit Community Cloud deployment.

---

## 🚀 Quick Start (Local)

```bash
git clone [https://github.com/joseph-harmon6776/ai-circuit-breaker.git](https://github.com/joseph-harmon6776/ai-circuit-breaker.git)
cd ai-circuit-breaker
pip install -r requirements.txt
streamlit run app.py
```

*(Optional: Add `GEMINI_API_KEY` to `.streamlit/secrets.toml` or Streamlit Cloud Secrets to enable live asynchronous Gate 3 Gemini incident briefings; otherwise, the app automatically uses its deterministic rule-based fallback summary.)*
