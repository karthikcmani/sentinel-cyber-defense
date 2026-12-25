# SENTINEL — Tool & Technology Stack Evaluation

Engineering trade-off analysis justifying each technology selected across SENTINEL's four tiers, documenting evaluated alternatives and rejection criteria.

---

## 1. Tier 1 — Telemetry Sensors & Event Streaming

### 1.1 Host Kernel Telemetry Collector
| Option | Strengths | Weaknesses / Risks | Decision |
| :--- | :--- | :--- | :--- |
| **Linux eBPF (`aya` Rust / `cilium/ebpf` Go)** | Kernel-space syscall visibility (`execve`, `connect`, `ptrace`, `openat`), zero kernel-module crash risk (eBPF verifier), supports **XDP** sub-ms packet drop containment. | Requires modern Linux kernel ($\ge 5.8$ BTF/CO-RE). | **Selected** (primary Linux sensor + XDP enforcement) |
| **Linux `auditd` only** | Built into standard distros, well-known log format. | High overhead under heavy syscall load, drop-prone netlink buffer, no programmable XDP containment. | **Fallback / Secondary** (ingested if eBPF unavailable) |
| **Windows Sysmon + ETW** | Rich process-creation, image-load, network, and LSASS access telemetry on Windows endpoints. | Windows-specific. | **Selected** (Windows endpoint collector) |

### 1.2 Encrypted Network Visibility
| Option | Strengths | Weaknesses / Risks | Decision |
| :--- | :--- | :--- | :--- |
| **Zeek / Suricata + JA4/JA4+ Fingerprinting** | Inspects TLS ClientHello/ServerHello, QUIC, and HTTP/2 metadata (`JA4`, `JA4S`, `JA4H`) to spot C2 malware **without breaking TLS encryption**. | Does not inspect decrypted payload contents (mitigated by pairing with host eBPF). | **Selected** |
| **TLS MITM Proxy Decryption** | Full payload inspection. | Breaks certificate pinning, raises severe privacy/compliance issues, adds proxy latency. | **Rejected** |

### 1.3 Streaming Message Broker & Serialization
| Option | Strengths | Weaknesses / Risks | Decision |
| :--- | :--- | :--- | :--- |
| **Redpanda (Kafka-API, C++ Raft)** | Drop-in Kafka wire compatibility, single binary, no JVM/ZooKeeper overhead, low tail latency for local/containerized deployments. | Newer ecosystem than JVM Kafka. | **Selected** (with full Kafka KRaft API compatibility) |
| **Apache Kafka (ZooKeeper mode)** | Industry standard. | Heavy RAM footprint (JVM + ZooKeeper), complex local orchestration. | **Rejected** (ZooKeeper deprecated; KRaft/Redpanda preferred) |
| **Protobuf OCSF v1.3+ vs. Raw JSON** | Compact binary encoding, strict schema enforcement via Schema Registry, zero field drift across tiers. | Requires schema compilation step. | **Selected (Protobuf OCSF)** |

---

## 2. Tier 2 — Analytics, ML & Explainability

| Component | Selected Tool | Rejected Alternative | Technical Justification |
| :--- | :--- | :--- | :--- |
| **Tabular Supervised** | **LightGBM + XGBoost (ONNX)** | Deep MLP / SVM | Superior tabular accuracy on flow/window statistics, microsecond inference, native exact **TreeSHAP** support. |
| **Zero-Day & Structural** | **PyTorch Autoencoder + Provenance GNN (GraphSAGE/TGN)** | One-Class SVM / Isolation Forest alone | Captures nonlinear manifold anomalies and structural process-socket-file relationships (LotL chains). |
| **XAI Attribution** | **TreeSHAP + Integrated Gradients** | KernelSHAP / LIME | KernelSHAP takes hundreds of ms per sample and throttles streaming throughput; TreeSHAP & IG run in real time. |
| **Calibration & Drift** | **Inductive Conformal Prediction + ADWIN/PSI** | Raw `predict_proba` thresholds | Raw ML probabilities are miscalibrated under shift; conformal $p$-values provide finite-sample FPR $\le \alpha$ guarantees. |
| **Investigation Copilot** | **Local LLM (Ollama/vLLM) + Neo4j GraphRAG** | Cloud API / Unconstrained prompt | Preserves sensitive forensic telemetry on-premise and enforces strict citation to Neo4j node IDs & SHAP outputs. |

---

## 3. Tier 3 — Correlation & Provenance Graph

| Component | Selected Tool | Rejected Alternative | Technical Justification |
| :--- | :--- | :--- | :--- |
| **Streaming CEP** | **Apache Flink / Bytewax** | Stateless Python loop / batch cron | Native event-time **watermarks** handle out-of-order distributed HLC streams accurately. |
| **Provenance Store** | **Neo4j (W3C-PROV model)** | PostgreSQL / Elasticsearch only | Multi-hop causal path queries (`Process -> Socket -> File -> Lateral Host`) run in milliseconds in native graph storage vs. expensive recursive SQL joins. |
| **Rule Taxonomy** | **Sigma + MITRE ATT&CK v16+ & D3FEND** | Proprietary ad-hoc rules | Portable, community-audited detection logic mapped directly to standardized adversarial & defensive matrices. |

---

## 4. Tier 4 — Forensic Vault, Zero-Trust SOAR & UI

| Component | Selected Tool | Rejected Alternative | Technical Justification |
| :--- | :--- | :--- | :--- |
| **Evidence Storage** | **MinIO (S3 Object Lock — Compliance WORM)** | Local filesystem / mutable DB BLOBs | Prevents deletion or overwrite of captured artifacts even by compromised admin accounts until retention expiry. |
| **Integrity & Signatures** | **RFC 6962 Merkle Log + TPM/PKCS#11 Ed25519 + Rekor/TSA** | Standalone local SHA-256 / unanchored key | Provides $O(\log N)$ inclusion & consistency proofs and external anchoring so server compromise cannot hide log tampering. |
| **Containment Guardrails** | **OPA (Rego) + WebAuthn/FIDO2 + TTL XDP** | Unchecked automated `iptables` scripts | Prevents self-DoS on critical gateways/DNS via declarative blast-radius policies and cryptographic human step-up approval. |
| **Control Plane & UI** | **FastAPI (async + WS) + React/TS + Cytoscape.js** | Static server-rendered templates | Supports high-frequency WebSocket alert streaming, interactive graph traversal, timeline scrubbing, and client-side proof verification. |
