# SENTINEL — Dataset Suitability & Leakage Audit

Evaluation of public cybersecurity datasets and synthetic purple-team corpora used to train, calibrate, and benchmark SENTINEL's hybrid AI and correlation engines.

---

## 1. Comparative Dataset Matrix

| Dataset | Year | Modality | Attack Coverage | Primary Role in SENTINEL | Key Limitations / Risks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **UNSW-NB15** | 2015 | Network Flows + PCAP | Fuzzers, Backdoors, DoS, Exploits, Generic, Recon, Shellcode, Worms | **Supervised Network Baseline & Ablation** (per synopsis) | No host syscalls/auth logs; synthetic IXIA generation artifacts; older 2015 threat profile. |
| **CICIDS2017** | 2017 | Network Flows + PCAP | Brute-Force, DoS/DDoS, Heartbleed, Botnet, Infiltration, Web, PortScan | **Supervised Network Baseline & Ablation** (per synopsis) | Documented CICFlowMeter bugs, extreme class skew, shortcut/leakage risks if IPs/timestamps are retained. |
| **CIC-IoT-2023** | 2023 | Modern Network Flows | DDoS, DoS, Recon, Web-based, Brute-Force, Spoofing, Mirai | **Modern Network Generalization Benchmark** | Network-centric; lacks host kernel provenance. |
| **BETH** | 2021 | Host Kernel Syscalls (`eBPF`) | Real-world cloud honeypot syscall traces (process, args, user, return) | **Host Anomaly & Autoencoder/GNN Training** | Limited multi-host lateral-movement topology. |
| **DARPA OpTC** | 2019–20 | Host + Network Provenance | Multi-stage APT campaigns across enterprise Windows hosts | **End-to-End Provenance GNN & Correlation Benchmark** | Large volume; requires strict OCSF normalization. |
| **SENTINEL Purple Lab** (MITRE Caldera / Atomic Red Team) | 2026 | Multi-Modal (`eBPF` + `JA4+` + `Auth` + `Sysmon`) | Full kill chain: Recon → Creds → PrivEsc → LotL Lateral → Encrypted C2 → Exfil | **Primary End-to-End System, Conformal & MTTD Validation** | Controlled virtualized lab scale (reproducible ground truth). |

---

## 2. Mandatory Leakage-Elimination Protocol (UNSW-NB15 & CICIDS2017)

Naive ML pipelines on 2015–2017 datasets frequently report inflated `99.9%` F1 scores due to **shortcut learning** rather than genuine behavioral detection. SENTINEL enforces the following preprocessing audit rules:

1. **Drop Identifier & Shortcut Columns:** Remove `Flow ID`, `Src IP`, `Dst IP`, raw `Timestamp`, and source-port biases so models cannot memorize attacker lab subnet IPs or attack-day wall-clock hours.
2. **Temporal / Scenario-Disjoint Splits:** Never random-shuffle packets/flows across the same attack burst into both train and test sets; split by contiguous capture sessions/scenarios to prevent temporal auto-correlation leakage.
3. **Zero-Variance & NaN/Inf Sanitization:** Clean `Infinity`/`NaN` flow-rate divisions (`Flow Bytes/s`, `Flow Packets/s`) consistently inside the fitted pipeline (`fit` on train split only, `transform` on validation/test) to prevent scaler leakage.
4. **Ablation Reporting:** Always report **both** standard cross-validation metrics and **leakage-stripped / cross-dataset generalization** metrics so external reviewers can inspect realistic performance without inflated claims.

---

## 3. Mapping Dataset Modalities to SENTINEL Tiers

* **Tier 2 Tabular Network Models (LightGBM / XGBoost + Conformal):** Trained and ablated on leakage-cleaned UNSW-NB15, CICIDS2017, and CIC-IoT-2023.
* **Tier 2 Host & Provenance Models (Autoencoder + Provenance GNN):** Trained on BETH kernel syscall sequences, DARPA OpTC provenance subgraphs, and benign baseline telemetry from the Purple Lab.
* **Tier 3 & Tier 4 End-to-End Validation:** Evaluated on multi-host **MITRE Caldera / Atomic Red Team** campaign replays producing synchronized `eBPF` + `JA4+` + authentication OCSF streams, measuring alert compression ratio, causal path accuracy, p99 detection latency, and RFC 6962 tamper detection.
