# SENTINEL Engineering Log

Authoritative chronological record of engineering baselines, architectural decisions, and verification results.

---

## 2026-12-25 — Architecture Hardening to 2026–2027 Production & Research Standard

### 1. Specification & Threat-Model Audit
Audited `Abstract & Synopsis/Synopsis/Synopsis_Sentinel.pdf` against 2026–2027 cybersecurity, distributed systems, ML, and digital forensics rigor. Identified and closed seven structural gaps:
1. **Dataset Leakage & Domain Chasm:** Retained `UNSW-NB15` and `CICIDS2017` strictly as leakage-audited baseline ablations; integrated modern multi-modal host/network benchmarks (`BETH`, `DARPA OpTC`, `CIC-IoT-2023`) and an automated `MITRE Caldera` / `Atomic Red Team` purple-team corpus.
2. **Distributed Time & Causality:** Replaced naive physical NTP alignment with **Hybrid Logical Clocks (HLC)** + kernel monotonic boot IDs + **NTS (RFC 8915)** so cross-host causal happens-before ordering is provable under jitter or clock poisoning.
3. **Encrypted-Traffic & Kernel Visibility:** Standardized on **Linux eBPF (`aya`/Rust)** + **Windows ETW/Sysmon** + **Zeek/Suricata JA4/JA4+** TLS/QUIC fingerprinting and DoH detection.
4. **XAI Latency & Calibrated Uncertainty:** Replaced slow general KernelSHAP bottlenecks with **TreeSHAP** (LightGBM/XGBoost) and **Integrated Gradients** (PyTorch Deep Autoencoder / Provenance GNN), wrapped in **Inductive Conformal Prediction** for mathematically bounded $\text{FPR} \le \alpha$, plus **ADWIN/PSI** drift monitoring and adversarial evasion hardening.
5. **Algorithmic Provenance Correlation:** Replaced static rules with **Flink/Bytewax watermarked CEP** + **Sigma / MITRE ATT&CK v16+ / D3FEND** feeding a **Neo4j W3C-PROV** graph with minimum-cost causal path extraction and blast-radius centrality, paired with a **grounded local GraphRAG copilot**.
6. **Non-Repudiable Forensic Custody:** Replaced locally re-signable ledgers with **MinIO WORM Object Lock (Compliance Mode)** + **RFC 6962 Transparency Merkle Log** ($O(\log N)$ inclusion & consistency proofs) + **TPM 2.0 / PKCS#11 HSM Ed25519** signing + external **Sigstore Rekor / RFC 3161 TSA** root anchoring.
7. **Zero-Trust Containment Safety:** Added **OPA (Rego)** blast-radius guardrails, **FIDO2/WebAuthn** step-up approval, and TTL auto-rollback **eBPF XDP** enforcement to prevent self-DoS.

### 2. Verified Host Development Baseline
- **OS:** Windows (`pwsh`)
- **Python:** 3.13.2
- **Node.js / npm:** v22.13.0 / 10.9.2
- **Java:** OpenJDK 21.0.13 LTS
- **Git:** 2.47.0.windows.2
- **Docker CLI:** 28.5.1 (Docker Desktop engine to be started when running the multi-container stack in `infra/docker-compose.yml`)

### 3. Next Engineering Milestone
- Execute **Phase 0**: initialize Python/Node workspaces, canonical **Protobuf OCSF v1.3+** + HLC contracts (`schemas/proto/`), and `infra/docker-compose.yml` (`Redpanda`, `Neo4j`, `MinIO WORM`, `OPA`, `SoftHSMv2`, `Ollama`).

---

## 2026-12-26 — Phase 0 Baseline & Tier 1 HLC Event Aligner
- Committed Phase 0 core contracts (`schemas/proto/sentinel_event.proto`, `services/common/hlc.py`, `services/common/event.py`, and `infra/docker-compose.yml`).
- Implemented `services/ingestion/aligner.py` (`HlcEventAligner` and `sort_events_causally`) with idempotent `event_id` deduplication and HLC watermark flushing.
- **Verification:** `pytest` passed **13/13** tests; `ruff check .` passed with zero issues.

---

## 2027-01-02 — Tier 1 Ingestion Pipeline & Tier 2 Conformal Analytics (~30% Milestone)
- Completed **Tier 1** (`services/ingestion/`): `network_ja4.py` (FoxIO JA4 TLS fingerprinting, DoH detection, C2 beaconing CV), `enricher.py` (asset criticality & IoC matching), and `pipeline.py` (`IngestionPipeline`).
- Built **Tier 2** (`services/analytics/`): `features.py` (leakage-audited sliding-window behavioral features + Shannon entropy), `conformal.py` (finite-sample Inductive Conformal Prediction + PSI drift monitor), and `detector.py` (behavioral z-score scorer with exact per-feature attributions).
- Wired the live Tier 1 -> Tier 2 pipeline into `services/api/demo_server.py` and `dashboard/src/App.tsx`.
- **Verification:** `pytest` passed **26/26** tests; `ruff check .` passed with zero issues; `npm run build` (`tsc --noEmit && vite build`) succeeded.
