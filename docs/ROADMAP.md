# SENTINEL — Hardened Implementation Roadmap (2026–2027)

Every phase has an explicit **Verification Gate**. No phase is considered complete until its automated tests and benchmark assertions pass.

---

## Phase 0: Core Contracts & Reproducible Infrastructure
- [x] Define hardened 2026–2027 4-tier architecture & zero-loophole verification matrix
- [ ] Configure Python 3.13 (`pyproject.toml`, `ruff`, `mypy`, `pytest`), Rust/Go toolchain specs, and React/TypeScript (`dashboard/`)
- [ ] Author canonical **Protobuf OCSF v1.3+** schemas (`schemas/proto/`) + **HLC** causal metadata envelope
- [ ] Build `infra/docker-compose.yml`: **Redpanda**, **Neo4j**, **MinIO (Object Lock WORM)**, **OPA**, **SoftHSMv2 / PKCS#11**, and **Ollama**

## Phase 1: Tier 1 — Kernel eBPF, JA4+ Network Telemetry & Causal Time Plane
- [ ] **Linux eBPF Sensor (`sensors/ebpf-agent/`):** Capture `execve`, `connect`, `ptrace`, `openat` + eBPF XDP drop hook
- [ ] **Network & Host Collectors:** Zeek/Suricata **JA4/JA4+** TLS/QUIC fingerprinting + DoH detector + Windows Sysmon/ETW parser
- [ ] **Ingestion Pipeline (`services/ingestion/`):** Redpanda Protobuf producer/consumer, OCSF validation, asset criticality & IoC enrichment
- [ ] **HLC + NTS Aligner:** Hybrid Logical Clock (`(pt, lc)`) + kernel `boot_id` + NTS (RFC 8915) skew verification
- **Gate:** Distributed out-of-order multi-host event stream passes strict HLC happens-before invariant tests (`pytest`).

## Phase 2: Tier 2 — Leakage-Free Hybrid AI, Conformal Calibration & Drift Monitoring
- [ ] **Leakage-Audited Feature Pipeline:** Sliding-window flow/host extractor; automated stripping of IP/port/timestamp leakage from UNSW-NB15 & CICIDS2017; loaders for BETH / OpTC / CIC-IoT-2023
- [ ] **Supervised + Fast XAI:** LightGBM & XGBoost ensemble + **TreeSHAP** microsecond attributions
- [ ] **Deep + Graph Zero-Day Models:** PyTorch **Deep Autoencoder** (**Integrated Gradients**) + **Temporal Provenance GNN (GraphSAGE/TGN)**
- [ ] **Conformal Prediction + Drift:** Inductive Conformal $p$-value calibrator (guaranteed $\text{FPR} \le \alpha$) + **ADWIN / PSI** drift monitor
- [ ] **Adversarial Robustness Suite:** Evasion benchmark (C2 jitter, packet padding, LotL mimicry) + adversarial retraining
- **Gate:** Benchmarks verify bounded FPR $\le \alpha$, sub-10ms p99 inference+XAI latency, and documented ablation tables.

## Phase 3: Tier 3 — Stateful Watermarked CEP & W3C-PROV Correlation
- [ ] **Watermarked CEP (`services/correlation/`):** Flink/Bytewax event-time sliding windows over HLC watermarks
- [ ] **Sigma + MITRE ATT&CK v16+ / D3FEND:** Declarative rule compiler and prerequisite–consequence causal scoring
- [ ] **Entity Resolution & Neo4j W3C-PROV:** Process-socket-file-principal provenance graph construction
- [ ] **Algorithmic Campaign Reconstruction:** Minimum-cost causal path extraction + blast-radius centrality + deterministic timeline builder
- **Gate:** Multi-stage attack trace collapses raw telemetry into an accurate unified incident graph with measured alert compression ratio.

## Phase 4: Tier 4 — Unforgeable Forensic Vault & Zero-Trust SOAR
- [ ] **RFC 3227 Collector:** Order-of-volatility volatile + persistent artifact capture
- [ ] **MinIO WORM + RFC 6962 Transparency Log:** Compliance-mode Object Lock + $O(\log N)$ Inclusion & Consistency Merkle proof engine
- [ ] **TPM 2.0 / PKCS#11 Ed25519 + Rekor/TSA:** Hardware-backed signing + external transparency/timestamp anchoring
- [ ] **Zero-Trust SOAR:** **OPA (Rego)** blast-radius guardrails + **FIDO2/WebAuthn** step-up approval + TTL auto-rollback XDP playbooks
- [ ] **Dossier Exporters:** **STIX 2.1** bundle generator + **Ed25519-signed PDF** forensic investigation report
- **Gate:** Single-byte tamper injection test deterministically fails consistency proof verification; OPA blocks self-DoS gateway isolation attempts.

## Phase 5: Control Plane, Grounded GraphRAG & Interactive SOC Console
- [ ] **FastAPI Async + WebSockets (`services/api/`):** Real-time alert/graph/drift streaming, proof verification endpoints, playbook orchestration
- [ ] **Grounded GraphRAG Copilot:** Local Ollama/vLLM assistant strictly citing Neo4j node IDs, MITRE D3FEND steps, and SHAP values
- [ ] **React + TypeScript SOC Dashboard (`dashboard/`):**
  - Conformal risk-ranked alert triage & TreeSHAP/Integrated-Gradient inspector
  - Interactive **Cytoscape.js** W3C-PROV attack provenance graph
  - HLC chronological timeline scrubber
  - RFC 6962 Merkle & Rekor/TPM cryptographic proof verifier UI
  - ADWIN/PSI drift telemetry & OPA containment approval console
- **Gate:** Full end-to-end live streaming UI verification under simulated load.

## Phase 6: Automated Purple-Team Lab & Examiner Proof Package
- [ ] **Dockerized Multi-Host Purple-Team Lab (`purple-lab/`):** Automated **MITRE Caldera / Atomic Red Team** multi-stage campaigns (Recon → Credential Access → PrivEsc → LotL Lateral Movement → JA4+ C2 Beaconing → Exfiltration)
- [ ] **Full Empirical Benchmark Report:** Throughput, p50/p95/p99 MTTD, conformal FPR, adversarial evasion, alert compression, and cryptographic tamper proofs
- [ ] **Academic Deliverables:** Complete thesis alignment tables, architecture diagrams, and live demo/viva runbook
