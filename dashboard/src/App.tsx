import { useState, type CSSProperties } from 'react';

interface TierInfo {
  id: number;
  name: string;
  tagline: string;
  status: 'Active' | 'Planned';
  plainSummary: string;
  techStack: string[];
}

const TIERS: TierInfo[] = [
  {
    id: 1,
    name: 'Tier 1 — Telemetry & Causal Time',
    tagline: 'Collect logs in one language & fix clock skew',
    status: 'Active',
    plainSummary:
      'Gathers host and network events into one OCSF v1.3+ format and uses Hybrid Logical Clocks (HLC) so cross-host events stay in true cause-and-effect order.',
    techStack: ['OCSF v1.3+ Protobuf', 'HLC Causal Clock', 'Out-of-Order Aligner', 'Redpanda'],
  },
  {
    id: 2,
    name: 'Tier 2 — Hybrid AI & Explainability',
    tagline: 'Detect known + zero-day attacks with low false alarms',
    status: 'Planned',
    plainSummary:
      'Scores telemetry using leakage-free ML models, explains every alert via TreeSHAP/Integrated Gradients, and bounds false positives using Conformal Prediction.',
    techStack: ['LightGBM / XGBoost', 'TreeSHAP', 'PyTorch Autoencoder', 'Conformal Prediction'],
  },
  {
    id: 3,
    name: 'Tier 3 — Causal Correlation & Graph',
    tagline: 'Turn thousands of noisy alerts into one attack story',
    status: 'Planned',
    plainSummary:
      'Links related processes, sockets, and files into a Neo4j W3C-PROV provenance graph so analysts see the full attack path from entry to target.',
    techStack: ['Stateful CEP', 'Sigma + MITRE ATT&CK', 'Neo4j W3C-PROV', 'Causal Path Solver'],
  },
  {
    id: 4,
    name: 'Tier 4 — Forensic Vault & Safe SOAR',
    tagline: 'Lock tamper-proof evidence & contain threats safely',
    status: 'Planned',
    plainSummary:
      'Stores evidence in immutable WORM storage with RFC 6962 Merkle proofs and Ed25519 signatures, while OPA policy gates prevent self-DoS containment.',
    techStack: ['MinIO WORM', 'RFC 6962 Merkle Log', 'Ed25519 Signing', 'OPA Rego Guardrails'],
  },
];

const styles: Record<string, CSSProperties> = {
  page: {
    minHeight: '100vh',
    margin: 0,
    background: 'radial-gradient(circle at top, #0f172a 0%, #020617 70%)',
    color: '#e2e8f0',
    fontFamily: 'system-ui, -apple-system, Segoe UI, Roboto, sans-serif',
  },
  splashWrap: {
    minHeight: '100vh',
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    justifyContent: 'center',
    padding: '24px',
    textAlign: 'center',
  },
  badge: {
    display: 'inline-block',
    padding: '6px 14px',
    borderRadius: '999px',
    background: 'rgba(56, 189, 248, 0.12)',
    border: '1px solid rgba(56, 189, 248, 0.35)',
    color: '#38bdf8',
    fontSize: '12px',
    fontWeight: 600,
    letterSpacing: '0.08em',
    textTransform: 'uppercase',
    marginBottom: '18px',
  },
  heroTitle: {
    fontSize: 'clamp(40px, 6vw, 64px)',
    fontWeight: 800,
    letterSpacing: '0.06em',
    margin: '0 0 12px',
    color: '#f8fafc',
  },
  heroSub: {
    maxWidth: '640px',
    fontSize: '17px',
    lineHeight: 1.6,
    color: '#94a3b8',
    margin: '0 0 28px',
  },
  pillRow: {
    display: 'flex',
    flexWrap: 'wrap',
    justifyContent: 'center',
    gap: '10px',
    marginBottom: '32px',
  },
  pill: {
    padding: '6px 12px',
    borderRadius: '8px',
    background: '#0f172a',
    border: '1px solid #1e293b',
    fontSize: '13px',
    color: '#cbd5e1',
  },
  primaryBtn: {
    padding: '13px 28px',
    borderRadius: '10px',
    border: 'none',
    background: 'linear-gradient(135deg, #0284c7, #2563eb)',
    color: '#ffffff',
    fontSize: '15px',
    fontWeight: 600,
    cursor: 'pointer',
    boxShadow: '0 10px 25px rgba(37, 99, 235, 0.35)',
  },
  container: {
    maxWidth: '1120px',
    margin: '0 auto',
    padding: '28px 20px 48px',
  },
  header: {
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '12px',
    paddingBottom: '20px',
    borderBottom: '1px solid #1e293b',
    marginBottom: '24px',
  },
  ghostBtn: {
    padding: '8px 14px',
    borderRadius: '8px',
    border: '1px solid #334155',
    background: '#0f172a',
    color: '#cbd5e1',
    fontSize: '13px',
    cursor: 'pointer',
  },
  kpiGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
    gap: '14px',
    marginBottom: '24px',
  },
  kpiCard: {
    background: 'rgba(15, 23, 42, 0.85)',
    border: '1px solid #1e293b',
    borderRadius: '12px',
    padding: '16px',
  },
  tierGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
    gap: '14px',
    marginBottom: '24px',
  },
  detailPanel: {
    background: 'rgba(15, 23, 42, 0.9)',
    border: '1px solid #1e293b',
    borderRadius: '14px',
    padding: '22px',
  },
};

export default function App() {
  const [showSplash, setShowSplash] = useState(true);
  const [selectedTierId, setSelectedTierId] = useState<number>(1);

  const selectedTier = TIERS.find((t) => t.id === selectedTierId) ?? TIERS[0];

  if (showSplash) {
    return (
      <div style={styles.page}>
        <main style={styles.splashWrap}>
          <span style={styles.badge}>MCA Main Project • 20MCA246</span>
          <h1 style={styles.heroTitle}>SENTINEL</h1>
          <p style={styles.heroSub}>
            Intelligent Cybersecurity Monitoring, Causal Threat Correlation, and Tamper-Evident
            Digital Forensics Platform.
          </p>
          <div style={styles.pillRow}>
            <span style={styles.pill}>OCSF v1.3+ Normalization</span>
            <span style={styles.pill}>HLC Causal Ordering</span>
            <span style={styles.pill}>Conformal AI + XAI</span>
            <span style={styles.pill}>W3C-PROV + Merkle Vault</span>
          </div>
          <button type="button" style={styles.primaryBtn} onClick={() => setShowSplash(false)}>
            Enter SOC Console →
          </button>
        </main>
      </div>
    );
  }

  return (
    <div style={styles.page}>
      <div style={styles.container}>
        <header style={styles.header}>
          <div>
            <div style={{ fontSize: '22px', fontWeight: 800, letterSpacing: '0.04em' }}>
              SENTINEL <span style={{ color: '#38bdf8', fontWeight: 500 }}>SOC Overview</span>
            </div>
            <div style={{ fontSize: '13px', color: '#94a3b8', marginTop: '4px' }}>
              Four-Tier Architecture &amp; Live Implementation Status
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span
              style={{
                padding: '5px 10px',
                borderRadius: '999px',
                background: 'rgba(16, 185, 129, 0.14)',
                border: '1px solid rgba(16, 185, 129, 0.4)',
                color: '#34d399',
                fontSize: '12px',
                fontWeight: 600,
              }}
            >
              Phase 0–1 Active
            </span>
            <button type="button" style={styles.ghostBtn} onClick={() => setShowSplash(true)}>
              Replay Splash
            </button>
          </div>
        </header>

        <section style={styles.kpiGrid}>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Event Contract</div>
            <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '6px' }}>OCSF v1.3+</div>
          </div>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Causal Time Plane</div>
            <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '6px' }}>HLC (pt, lc)</div>
          </div>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Automated Tests</div>
            <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '6px', color: '#34d399' }}>
              13 / 13 Passing
            </div>
          </div>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Infra Services</div>
            <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '6px' }}>5 Containerized</div>
          </div>
        </section>

        <section style={styles.tierGrid}>
          {TIERS.map((tier) => {
            const isSelected = tier.id === selectedTier.id;
            return (
              <button
                key={tier.id}
                type="button"
                onClick={() => setSelectedTierId(tier.id)}
                style={{
                  textAlign: 'left',
                  padding: '16px',
                  borderRadius: '12px',
                  cursor: 'pointer',
                  background: isSelected ? 'rgba(56, 189, 248, 0.12)' : 'rgba(15, 23, 42, 0.8)',
                  border: isSelected ? '1px solid #38bdf8' : '1px solid #1e293b',
                  color: '#e2e8f0',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    marginBottom: '8px',
                  }}
                >
                  <span style={{ fontSize: '12px', fontWeight: 700, color: '#38bdf8' }}>
                    TIER {tier.id}
                  </span>
                  <span
                    style={{
                      fontSize: '11px',
                      padding: '2px 8px',
                      borderRadius: '999px',
                      background:
                        tier.status === 'Active'
                          ? 'rgba(16, 185, 129, 0.15)'
                          : 'rgba(148, 163, 184, 0.15)',
                      color: tier.status === 'Active' ? '#34d399' : '#94a3b8',
                    }}
                  >
                    {tier.status}
                  </span>
                </div>
                <div style={{ fontSize: '15px', fontWeight: 700, marginBottom: '6px' }}>
                  {tier.name.replace(`Tier ${tier.id} — `, '')}
                </div>
                <div style={{ fontSize: '13px', color: '#94a3b8', lineHeight: 1.4 }}>
                  {tier.tagline}
                </div>
              </button>
            );
          })}
        </section>

        <section style={styles.detailPanel}>
          <div style={{ fontSize: '12px', color: '#38bdf8', fontWeight: 700, marginBottom: '6px' }}>
            SELECTED ARCHITECTURE LAYER
          </div>
          <h2 style={{ margin: '0 0 10px', fontSize: '20px', color: '#f8fafc' }}>
            {selectedTier.name}
          </h2>
          <p style={{ margin: '0 0 16px', color: '#cbd5e1', lineHeight: 1.6, fontSize: '15px' }}>
            {selectedTier.plainSummary}
          </p>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
            {selectedTier.techStack.map((item) => (
              <span key={item} style={styles.pill}>
                {item}
              </span>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
