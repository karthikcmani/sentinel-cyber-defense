# SENTINEL — Literature Review & Gap Analysis

This document synthesizes the core academic literature referenced in `Synopsis_Sentinel.pdf` alongside modern distributed-systems, explainable-AI, and cryptographic-transparency standards (2024–2026) that bridge the gaps identified in conventional SIEM/IDS architectures.

---

## 1. Foundational Literature (Synopsis Baseline)

| Ref | Citation | Core Contribution | Identified Gaps for 2026–2027 |
| :--- | :--- | :--- | :--- |
| **[1]** | A. L. Buczak & E. Guven, *"A survey of data mining and machine learning methods for cyber security intrusion detection,"* IEEE Commun. Surveys Tuts., vol. 18, no. 2, pp. 1153–1176, 2016. | Comprehensive taxonomy of supervised, unsupervised, and hybrid ML/DM classifiers for misuse and anomaly detection; highlights computational complexity and labeled-data bottlenecks. | Pre-dates modern eBPF kernel telemetry, encrypted TLS fingerprinting (JA4+), graph neural provenance models, calibrated conformal prediction, and real-time XAI latency constraints. |
| **[2]** | N. Moustafa & J. Slay, *"UNSW-NB15: A comprehensive data set for network intrusion detection systems,"* Proc. MilCIS, pp. 1–6, 2015. | Introduced 49 flow/content/time features across 9 modern (2015-era) attack families generated via IXIA PerfectStorm to replace KDD'99/NSL-KDD. | Network-flow only (no OS syscalls, Sysmon, or authentication logs); synthetic traffic generator artifacts; lacks modern cloud/container/LotL and DoH/QUIC C2 vectors. |
| **[3]** | I. Sharafaldin, A. H. Lashkari, & A. A. Ghorbani, *"Toward generating a new intrusion detection dataset and intrusion traffic characterization,"* Proc. ICISSP, pp. 108–116, 2018. | Introduced CICIDS2017 with 80+ CICFlowMeter bidirectional flow features and B-Profile benign user emulation across multi-day attack scenarios. | Subsequent independent audits documented CICFlowMeter feature-extraction bugs, extreme class imbalance, and IP/timestamp shortcut leakage if naive train/test splits are used. |
| **[4]** | P. Ning, Y. Cui, & D. S. Reeves, *"Constructing attack scenarios through correlation of intrusion alerts,"* Proc. 9th ACM CCS, pp. 245–254, 2002. | Formalized **prerequisite–consequence hyper-alert correlation graphs** to fuse isolated alerts into multi-stage intrusion scenarios and reduce alert volume. | Relies on manually authored predicates over homogeneous IDS alerts; lacks cross-host causal clock guarantees (HLC), container/process provenance graphs (W3C-PROV), and automated graph-path scoring. |
| **[5]** | D. Brezinski & T. Killalea, *"Guidelines for evidence collection and archiving,"* IETF **RFC 3227 (BCP 55)**, Feb. 2002. | Established the **order of volatility** principle, minimal-footprint acquisition, and chain-of-custody documentation requirements for digital forensics. | Procedural guideline only—does not prescribe cryptographic append-only data structures, protection against compromised host signing keys, or immutable WORM storage semantics. |

---

## 2. Modern Architectural Extensions Closing the Literature Gaps

### 2.1 Distributed Time & Causal Ordering
* **Limitation of Physical NTP:** Standard NTP exhibits variable network jitter and lacks protection against unauthenticated clock-skew injection, making physical timestamps insufficient to prove strict cross-host *happens-before* ($e_1 \rightarrow e_2$) causality.
* **Adopted Solution:** Combine **Hybrid Logical Clocks (HLC)** `(physical_time, logical_counter)` with kernel monotonic boot timestamps (`CLOCK_MONOTONIC_RAW`) and authenticated **NTS (Network Time Security, IETF RFC 8915)**.

### 2.2 Calibrated Uncertainty & Low-Latency Explainability
* **Explainability Bottleneck:** Model-agnostic KernelSHAP requires hundreds of perturbed forward passes per instance, creating unacceptable streaming latency.
* **Adopted Solution:** Use **TreeSHAP** (exact polynomial-time attributions for LightGBM/XGBoost) and **Integrated Gradients** (for PyTorch Autoencoder/GNN models), wrapped in **Inductive Conformal Prediction** to yield valid conformal $p$-values with a mathematically bounded False Positive Rate ($\text{FPR} \le \alpha$), alongside **ADWIN / PSI** drift monitoring.

### 2.3 Tamper-Evident Transparency Logs & Root-of-Trust Forensics
* **Local Key-Compromise Gap:** An Ed25519 signature generated solely with a local host key fails non-repudiation if an adversary escalates to root on the logging server.
* **Adopted Solution:** Combine **S3 Object Lock WORM (Compliance Mode)** with an **RFC 6962-style Merkle Transparency Log** (supporting $O(\log N)$ *Inclusion* and *Consistency* proofs), hardware-isolated **TPM 2.0 / PKCS#11 HSM** signing keys, and external anchoring to **Sigstore Rekor / RFC 3161 TSA**.

### 2.4 Grounded GraphRAG for Investigation Assistance
* **LLM Hallucination Risk:** Unconstrained LLMs invent nonexistent IPs, CVEs, or causal links during triage.
* **Adopted Solution:** Constrain a local open-weight LLM (Ollama/vLLM) to **GraphRAG** retrieval over verified Neo4j W3C-PROV subgraphs, MITRE ATT&CK/D3FEND knowledge, and SHAP vectors, enforcing mandatory node-ID citations.

---

## 3. Summary Synthesis for Guide Review
SENTINEL preserves every objective of the approved synopsis while replacing brittle legacy assumptions (2015–2017 network-only ML, naive NTP, manual correlation predicates, slow XAI, and single-key local logs) with verifiable distributed systems, formal provenance graphs, calibrated ML, and cryptographic transparency proofs.
