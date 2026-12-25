# SENTINEL — Hardened Autonomous Cyber-Defense & Cryptographic Digital Forensics Platform

> **Course:** 20MCA246 Main Project  
> **Author:** Karthik C Mani (Roll No: 29)  
> **Synopsis Alignment:** [Synopsis_Sentinel.pdf](../Abstract%20&%20Synopsis/Synopsis/Synopsis_Sentinel.pdf)  
> **Target Standard:** 2026–2027 Production-Grade Distributed Security & Verifiable Forensics Architecture

**SENTINEL** is a four-tier distributed security monitoring, causal threat correlation, and tamper-evident digital investigation platform engineered to close the detection, causality, adversarial-robustness, and evidentiary-integrity gaps of conventional SIEM/IDS stacks.

## Core Engineering Pillars
1. **Kernel-Level Telemetry & Provable Causal Ordering:** Linux eBPF (`aya` Rust / `cilium/ebpf`), Windows ETW/Sysmon, and Zeek/Suricata + **JA4/JA4+** encrypted TLS fingerprinting streamed via **Protobuf OCSF v1.3+** over **Redpanda / Kafka KRaft**, ordered with **Hybrid Logical Clocks (HLC)** + kernel monotonic boot IDs + **NTS (RFC 8915)**.
2. **Leakage-Free, Conformal-Calibrated Hybrid AI + Grounded GraphRAG:** **LightGBM/XGBoost** (`TreeSHAP`), **Deep Autoencoder** (`Integrated Gradients`), and **Temporal Provenance GNN (GraphSAGE/TGN)** wrapped in **Inductive Conformal Prediction** (bounded FPR $\le \alpha$), **ADWIN/PSI drift detection**, adversarial evasion hardening, and a hallucination-free **local GraphRAG SOC Copilot** strictly grounded in Neo4j node IDs and SHAP vectors.
3. **Stateful Watermarked CEP & W3C-PROV Attack Graphs:** **Apache Flink / Bytewax** watermarked out-of-order streaming CEP + **Sigma / MITRE ATT&CK v16+ / D3FEND** mapped into a **Neo4j W3C-PROV** causal provenance graph with automated minimum-cost causal path extraction and blast-radius centrality scoring.
4. **Unforgeable Cryptographic Forensics & Zero-Trust SOAR:** **RFC 3227** order-of-volatility capture persisted in **MinIO WORM Object Lock (Compliance Mode)**, indexed in an **RFC 6962 Transparency Merkle Log** ($O(\log N)$ inclusion & consistency proofs), signed by **TPM 2.0 / PKCS#11 HSM-backed Ed25519** keys, externally anchored to **Sigstore Rekor / RFC 3161 TSA**, and gated by **OPA (Rego)** blast-radius guardrails + **FIDO2/WebAuthn** step-up authorization with TTL auto-rollback eBPF XDP containment.

## Repository Structure

```text
Sentinel/
├── docs/
│   ├── ARCHITECTURE.md        # Complete 4-tier 2026-2027 hardened system specification
│   ├── ROADMAP.md             # Verification-gated implementation phases (Phases 0–7)
│   └── ENGINEERING_LOG.md     # Architectural decision records & verification log
├── infra/
│   ├── docker-compose.yml     # Redpanda/Kafka KRaft, Neo4j, MinIO WORM, Flink, OPA, Ollama
│   └── policies/              # OPA Rego containment guardrails & retention policies
├── schemas/
│   └── proto/                 # Canonical OCSF v1.3+ Protobuf & HLC causal envelope contracts
├── sensors/
│   ├── ebpf-agent/            # Rust (aya) / Go eBPF syscall & XDP containment sensor
│   ├── network-ja4/           # Zeek/Suricata JA4/JA4+ TLS & DoH/QUIC flow sensor
│   └── sysmon-etw/            # Windows Sysmon/ETW forwarder
├── services/
│   ├── ingestion/             # Redpanda/Kafka consumers, OCSF validator, HLC/NTS aligner, IoC enricher
│   ├── analytics/             # Leakage-free feature engine, ML/GNN/Autoencoder, Conformal, TreeSHAP, Drift, GraphRAG
│   ├── correlation/           # Watermarked CEP, Sigma/ATT&CK mapper, Neo4j W3C-PROV, causal path solver
│   ├── forensics/             # RFC 3227 collector, MinIO WORM, RFC 6962 Merkle, TPM/HSM Ed25519, Rekor/TSA, PDF/STIX 2.1
│   └── api/                   # FastAPI async control plane, WebSocket bus, FIDO2/OPA SOAR orchestrator
├── dashboard/                 # React + TypeScript + Cytoscape SOC console, timeline scrubber, proof verifier
├── datasets/                  # Leakage-audited UNSW-NB15/CICIDS2017 ablations, BETH/OpTC/CIC-IoT-2023 loaders
├── purple-lab/                # Dockerized multi-host MITRE Caldera & Atomic Red Team evaluation testbed
└── tests/                     # Unit, contract, cryptographic tamper, adversarial evasion & p99 latency tests
```

## Documentation
- [System Architecture](docs/ARCHITECTURE.md)
- [Implementation Roadmap](docs/ROADMAP.md)
- [Literature Review & Gap Analysis](docs/LITERATURE_REVIEW.md)
- [Tool & Technology Stack Evaluation](docs/TOOL_EVALUATION.md)
- [Dataset Suitability & Leakage Audit](docs/DATASET_EVALUATION.md)
- [Engineering Log](docs/ENGINEERING_LOG.md)
