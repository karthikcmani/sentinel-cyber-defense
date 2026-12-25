# SENTINEL — Hardened 2026–2027 System Architecture

> Built to satisfy every objective in `Synopsis_Sentinel.pdf` while eliminating the seven classic SIEM/ML/forensics failure modes: dataset leakage, physical clock skew, toy correlation, slow XAI bottlenecks, self-DoS containment, uncalibrated false positives, and single-host key-compromise ledger forgery.

---

## 1. End-to-End Four-Tier Architecture

```mermaid
flowchart TB
    subgraph T1["Tier 1: Kernel & Network Telemetry + Causal Time Plane"]
        EBPF["Linux eBPF Agent (aya/Rust: execve, connect, ptrace, openat)"]
        NET["Zeek / Suricata + JA4/JA4+ TLS & DoH/QUIC Sensor"]
        WIN["Windows Sysmon / ETW Forwarder"]
        RP["Redpanda / Kafka KRaft + Protobuf Schema Registry (OCSF v1.3+)"]
        HLC["HLC + Kernel Boot-ID + NTS (RFC 8915) Causal Aligner + IoC Enricher"]
        EBPF --> RP
        NET --> RP
        WIN --> RP
        RP --> HLC
    end

    subgraph T2["Tier 2: Leakage-Free Hybrid AI, Conformal Calibration & GraphRAG"]
        FE["Stateful Sliding-Window Feature Engine (Zero-Leakage Flows + Host Windows)"]
        SUP["LightGBM & XGBoost + TreeSHAP (us-latency)"]
        DEEP["Deep Autoencoder + Temporal Provenance GNN (GraphSAGE/TGN) + Integrated Gradients"]
        CONF["Inductive Conformal Predictor (Guaranteed FPR <= alpha) + ADWIN/PSI Drift"]
        ADV["Adversarial Evasion Detector & Hardened Scoring"]
        RAG["Grounded Local LLM GraphRAG Copilot (Ollama/vLLM -> Neo4j IDs + SHAP only)"]
        HLC --> FE
        FE --> SUP
        FE --> DEEP
        SUP --> CONF
        DEEP --> CONF
        CONF --> ADV
        ADV --> RAG
    end

    subgraph T3["Tier 3: Watermarked Streaming CEP & W3C-PROV Provenance Engine"]
        CEP["Apache Flink / Bytewax Watermarked Stateful CEP"]
        SIGMA["Sigma + MITRE ATT&CK v16+ & D3FEND Mapper"]
        ER["Cross-Source Entity Resolution (Host UUID, Process GUID, Socket 5-tuple, Principal)"]
        NEO["Neo4j W3C-PROV Attack Provenance Graph"]
        SOLVE["Minimum-Cost Causal Path Solver & Blast-Radius Centrality"]
        CONF --> CEP
        CEP --> SIGMA
        SIGMA --> ER
        ER --> NEO
        NEO --> SOLVE
        SOLVE --> RAG
    end

    subgraph T4["Tier 4: Unforgeable Forensic Vault, Zero-Trust SOAR & SOC Plane"]
        RFC["RFC 3227 Order-of-Volatility Collector"]
        WORM["MinIO WORM Object Lock (Compliance Mode)"]
        MERKLE["RFC 6962 Transparency Merkle Log (Inclusion + Consistency Proofs)"]
        HSM["TPM 2.0 / PKCS#11 HSM Ed25519 Signer + Sigstore Rekor / RFC 3161 TSA Anchor"]
        OPA["OPA (Rego) Blast-Radius Guardrails + FIDO2/WebAuthn Step-Up + XDP Auto-Rollback"]
        API["FastAPI Async Control Plane + WebSocket Stream + Signed PDF / STIX 2.1 Exporter"]
        UI["React + TypeScript + Cytoscape SOC Dashboard & Proof Verifier"]
        SOLVE --> RFC
        RFC --> WORM
        WORM --> MERKLE
        MERKLE --> HSM
        SOLVE --> OPA
        OPA --> EBPF
        HSM --> API
        SOLVE --> API
        API --> UI
    end
```

---

## 2. Tier-by-Tier Deep Specification

### Tier 1 — Kernel & Network Telemetry + Provable Causal Time (`sensors/`, `schemas/`, `services/ingestion/`)
* **Real Kernel & Encrypted-Traffic Sensors:**
  * **Linux eBPF Sensor (`sensors/ebpf-agent/`):** Built in Rust (`aya`) or Go (`cilium/ebpf`), hooking tracepoints/kprobes (`sched_process_exec`, `sys_enter_connect`, `sys_enter_ptrace`, `security_file_open`, `bpf_prog_load`) plus an **eBPF XDP** ingress enforcement hook for deterministic, sub-millisecond containment.
  * **Encrypted Network Sensor (`sensors/network-ja4/`):** Zeek/Suricata flow extraction augmented with **JA4 / JA4+ TLS, QUIC, and HTTP/2 client/server fingerprinting** and **DNS-over-HTTPS (DoH)** periodicity detectors—exposing modern encrypted C2 without TLS MITM decryption.
  * **Windows Host Telemetry (`sensors/sysmon-etw/`):** Sysmon/ETW ingestion mapping process creation, LSASS memory access, and Kerberos/NTLM authentication events.
* **Canonical Streaming Transport:**
  * **Redpanda (Kafka-protocol, C++ Raft, zero-JVM) / Apache Kafka KRaft** partitioned by `host_uuid`.
  * Strict **Protobuf-compiled OCSF v1.3+** contracts (`schemas/proto/`) enforced via Schema Registry across `NetworkActivity`, `ProcessActivity`, `FileActivity`, `Authentication`, and `DetectionFinding`.
* **Mathematically Sound Causal Ordering (Eliminating Plain-NTP Skew):**
  * Plain NTP cannot guarantee causal ordering under network jitter or time-poisoning attacks. SENTINEL assigns every event a **Hybrid Logical Clock (HLC)** tuple `(pt, lc)` paired with kernel monotonic boot timestamps (`CLOCK_MONOTONIC_RAW`) and `boot_id`, synchronized externally over **NTS (Network Time Security, RFC 8915)**.
  * Whenever event $e_1$ triggers cross-host communication received as $e_2$, the HLC invariant guarantees $HLC(e_1) < HLC(e_2)$ across all distributed nodes.

---

### Tier 2 — Leakage-Free Hybrid AI, Conformal Uncertainty & Grounded GraphRAG (`services/analytics/`)
* **Eliminating Dataset Leakage & Domain-Shift Gaps:**
  * **UNSW-NB15** and **CICIDS2017** are retained strictly as **leakage-audited baseline ablations** (all flow-ID, raw IP, port-bias, and timestamp artifact columns are stripped before training, and CICFlowMeter packet-timing anomalies are documented).
  * Multi-modal host+network training and validation combine modern benchmarks (**BETH** kernel syscalls, **DARPA OpTC** host/network provenance, **CIC-IoT-2023**) with reproducible multi-host purple-team telemetry generated by **MITRE Caldera & Atomic Red Team** (`purple-lab/`).
* **Dual-Modal + Graph Detection Pipeline:**
  * **Tabular Supervised Ensemble:** **LightGBM + XGBoost** exported to ONNX/native C++ inference, explained in microseconds via **TreeSHAP** (no slow KernelSHAP bottlenecks in the hot path).
  * **Zero-Day Deep + Graph Anomaly Models:**
    * PyTorch **Deep Autoencoder** over sliding-window host/network behavioral vectors, attributed via **Integrated Gradients**.
    * **Temporal Provenance GNN (GraphSAGE / Temporal Graph Network)** scoring anomalous process-socket-file neighborhoods to catch Living-off-the-Land (LotL) chains that evade per-event classifiers.
* **Inductive Conformal Prediction (Guaranteed False-Positive Bounds):**
  * Raw anomaly scores are non-calibrated. SENTINEL wraps all model outputs in **Inductive Conformal Prediction**, converting scores into valid conformal $p$-values against a rolling calibration set, providing a **mathematically bounded False Positive Rate** ($\text{FPR} \le \alpha$, e.g., $\alpha = 0.01$) and explicit uncertainty abstention flags.
* **Concept Drift & Adversarial Evasion Hardening:**
  * Continuous **ADWIN + Population Stability Index (PSI)** monitors feature/score drift per OCSF class and triggers recalibration alerts.
  * Adversarial hardening pipeline evaluates and trains against **C2 timing-jitter injection, packet-size padding, and LotL binary masquerading**.
* **Hallucination-Free Local GraphRAG SOC Copilot:**
  * Local open-weight LLM served via **Ollama / vLLM** constrained by strict structured JSON retrieval: it queries **Neo4j subgraphs + MITRE ATT&CK/D3FEND + TreeSHAP/Integrated-Gradient vectors** and is forbidden from generating ungrounded claims (every sentence cites exact `event_id`, `node_id`, and SHAP contribution).

---

### Tier 3 — Watermarked Streaming CEP & W3C-PROV Provenance Engine (`services/correlation/`)
* **True Stateful Streaming CEP:** **Apache Flink (PyFlink) / Bytewax** stateful operators with **event-time HLC watermarks** and allowed-lateness windows—handling real out-of-order distributed arrival without losing causal links.
* **Standardized Detection Rules:** **Sigma** rules compiled into streaming CEP predicates + **MITRE ATT&CK v16+** tactic/technique tags and **MITRE D3FEND** defensive countermeasures.
* **Cross-Source Entity Resolution:** Resolves transient IP leases, NAT translations, host UUIDs, container IDs (`cgroup`), process GUIDs (`pid + start_time + host_uuid`), and user/service principals into canonical Neo4j entities.
* **W3C-PROV Causal Provenance Graph & Algorithmic Campaign Reconstruction:**
  * Models strict provenance semantics in **Neo4j**: `(:Host)`, `(:Principal)`, `(:Process)-[:SPAWNED|INJECTED|OPENED|CONNECTED]->(:Process|:File|:Socket)`.
  * Replaces naive hardcoded `if-else` correlation with **Minimum-Cost Causal Path Extraction (Dijkstra / Viterbi over prerequisite–consequence edge weights)** and **Betweenness/Blast-Radius Centrality**, automatically collapsing thousands of noisy alerts into unified multi-stage incident graphs from Initial Access through Lateral Movement and Exfiltration.

---

### Tier 4 — Unforgeable Forensic Vault, Zero-Trust SOAR & SOC Control Plane (`services/forensics/`, `services/api/`, `dashboard/`)
* **RFC 3227 Order-of-Volatility Acquisition:** Upon escalation, collects artifacts strictly ordered from most volatile to persistent (active sockets/ARP/routing tables → process memory/maps & eBPF ringbuffers → volatile `/proc` descriptors → system/auth logs → disk file hashes).
* **Defeating Root / Server-Compromise Ledger Forgery:**
  * **Immutable WORM Storage:** Artifacts are streamed directly into **MinIO configured with S3 Object Lock (Compliance Mode)** so even an administrative compromise cannot overwrite or truncate evidence prior to retention expiry.
  * **RFC 6962 Transparency Merkle Log:** Every artifact digest (`SHA-256`) and custody transition is appended to an RFC 6962-compliant Merkle tree generating **$O(\log N)$ Inclusion Proofs and Consistency Proofs**—mathematically proving append-only integrity without trusting database state.
  * **Hardware Root-of-Trust & External Anchoring:** Signed tree heads (STH) are signed with **Ed25519 keys sealed in TPM 2.0 / PKCS#11 SoftHSMv2/YubiHSM**, and Merkle roots are anchored externally to a **Sigstore Rekor Transparency Log / RFC 3161 Timestamp Authority (TSA)** so post-hoc tampering is universally detectable.
* **Zero-Trust Autonomous Containment (No Self-DoS):**
  * All containment playbooks (host isolation, eBPF XDP IP/JA4 drop, credential revocation) pass through **OPA (Open Policy Agent / Rego)** policy gates enforcing infrastructure allowlists (DNS, gateways, controllers) and maximum blast-radius thresholds.
  * High-severity actions require **WebAuthn/FIDO2 hardware step-up approval** from an analyst and carry mandatory **auto-rollback TTL leases**.
* **Real-Time SOC Console & Standardized Reporting:**
  * **FastAPI async + WebSocket** control plane feeding a **React + TypeScript + Cytoscape.js** dashboard: live conformal risk-ranked triage, interactive W3C-PROV attack graph, HLC timeline scrubber, one-click Merkle inclusion/consistency & Rekor proof verification, drift telemetry, and Grounded GraphRAG analyst assistant.
  * Exports **STIX 2.1** threat-intelligence bundles and **Ed25519-signed PDF** forensic investigation dossiers.

---

## 3. Empirical Proof Matrix (Examiner Verification Benchmarks)

Every claim in this architecture is verified by reproducible automated benchmarks in `tests/` and `purple-lab/`:

| Verification Dimension | Metric / Test Protocol | Target Evidence |
| :--- | :--- | :--- |
| **1. Leakage-Free ML Rigor** | Ablation on UNSW-NB15 & CICIDS2017 (with vs. without leakage columns) + BETH / OpTC / Caldera | Macro-F1, PR-AUC, zero data-leakage audit report |
| **2. Calibrated Uncertainty** | Inductive Conformal Prediction across clean & shifted test splits | Empirical FPR $\le \alpha$ verification plot + ADWIN drift recovery curve |
| **3. Adversarial Robustness** | C2 timing-jitter, packet-padding, and LotL mimicry evasion suite | Detection recall before vs. after adversarial hardening |
| **4. Correlation & Compression** | Multi-host Caldera campaign replay (`Recon -> Creds -> PrivEsc -> Lateral -> Exfil`) | **Alert Compression Ratio** (raw telemetry → alerts → unified incident graph) & path precision |
| **5. Streaming Latency & Scale** | End-to-end eBPF/Redpanda → Flink/ML → Neo4j → WebSocket benchmark | **p50 / p95 / p99 MTTD** and sustained events/sec throughput |
| **6. Cryptographic Non-Repudiation** | Single-byte tampering injection into stored WORM artifact & Merkle leaf | **RFC 6962 Consistency Proof + Rekor/TPM Ed25519** instantaneous tamper pinpointing |
