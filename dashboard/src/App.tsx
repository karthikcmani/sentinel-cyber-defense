import { useEffect, useState, type CSSProperties } from 'react';

interface LiveEvent {
  event_id: string;
  ocsf_class: number;
  severity: number;
  hlc: {
    physical_time_ns: number;
    logical_counter: number;
    host_uuid: string;
  };
  actor?: {
    pid?: number;
    process_name?: string;
    command_line?: string;
  } | null;
  src_endpoint?: {
    ip?: string;
    port?: number;
  } | null;
  dst_endpoint?: {
    ip?: string;
    port?: number;
  } | null;
  file_path?: string;
  attributes?: Record<string, string>;
}

interface AnalyticsSummary {
  anomaly_score: number;
  conformal_p_value: number;
  is_anomalous: boolean;
  top_contributors: { feature: string; z_score: number }[];
}

interface LiveTelemetryResult {
  host: string;
  total_captured: number;
  processes_scanned: number;
  flagged_count: number;
  analytics: AnalyticsSummary;
  events: LiveEvent[];
  process_events: LiveEvent[];
}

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
    background: 'linear-gradient(135deg, #059669, #0d9488)',
    color: '#ffffff',
    fontSize: '15px',
    fontWeight: 600,
    cursor: 'pointer',
    boxShadow: '0 10px 25px rgba(13, 148, 136, 0.3)',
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
  detailPanel: {
    background: 'rgba(15, 23, 42, 0.9)',
    border: '1px solid #1e293b',
    borderRadius: '14px',
    padding: '22px',
  },
};

export default function App() {
  const [showSplash, setShowSplash] = useState(true);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [liveResult, setLiveResult] = useState<LiveTelemetryResult | null>(null);
  const [liveLoading, setLiveLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<'processes' | 'network'>('processes');
  const [backendStatus, setBackendStatus] = useState<{ online: boolean; host: string }>({
    online: false,
    host: 'Connecting...',
  });

  useEffect(() => {
    let active = true;
    fetch('http://127.0.0.1:8000/api/health')
      .then((resp) => (resp.ok ? resp.json() : Promise.reject(new Error('offline'))))
      .then((data: { status?: string; host?: string }) => {
        if (active && data.status === 'ok') {
          setBackendStatus({ online: true, host: data.host ?? 'local-host' });
        }
      })
      .catch(() => {
        if (active) {
          setBackendStatus({ online: false, host: 'Backend offline' });
        }
      });
    return () => {
      active = false;
    };
  }, []);

  async function scanLiveMachine() {
    setLiveLoading(true);
    setLiveError(null);
    try {
      const resp = await fetch('http://127.0.0.1:8000/api/live-telemetry');
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = (await resp.json()) as LiveTelemetryResult;
      setLiveResult(data);
    } catch {
      setLiveError(
        'Backend not reachable on http://127.0.0.1:8000. Run: .\\.venv\\Scripts\\python.exe -m services.api.demo_server',
      );
    } finally {
      setLiveLoading(false);
    }
  }

  if (showSplash) {
    return (
      <div style={styles.page}>
        <main style={styles.splashWrap}>
          <span style={styles.badge}>MCA Main Project • 20MCA246</span>
          <h1 style={styles.heroTitle}>SENTINEL</h1>
          <p style={styles.heroSub}>
            Real-Time Cybersecurity Telemetry Collector, OCSF v1.3+ Normalizer, and Hybrid Logical
            Clock (HLC) Monitor.
          </p>
          <div style={styles.pillRow}>
            <span style={styles.pill}>OCSF v1.3+ Contract</span>
            <span style={styles.pill}>HLC Causal Clock</span>
            <span style={styles.pill}>Live Windows Host Telemetry</span>
          </div>
          <button
            type="button"
            style={{
              ...styles.primaryBtn,
              background: 'linear-gradient(135deg, #0284c7, #2563eb)',
              boxShadow: '0 10px 25px rgba(37, 99, 235, 0.35)',
            }}
            onClick={() => setShowSplash(false)}
          >
            Enter Live Monitor →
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
              SENTINEL <span style={{ color: '#38bdf8', fontWeight: 500 }}>Live Host Monitor</span>
            </div>
            <div style={{ fontSize: '13px', color: '#94a3b8', marginTop: '4px' }}>
              Real-Time OCSF v1.3+ &amp; HLC Telemetry Stream
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span
              style={{
                padding: '5px 10px',
                borderRadius: '999px',
                background: backendStatus.online
                  ? 'rgba(16, 185, 129, 0.14)'
                  : 'rgba(239, 68, 68, 0.14)',
                border: backendStatus.online
                  ? '1px solid rgba(16, 185, 129, 0.4)'
                  : '1px solid rgba(239, 68, 68, 0.4)',
                color: backendStatus.online ? '#34d399' : '#f87171',
                fontSize: '12px',
                fontWeight: 600,
              }}
            >
              {backendStatus.online ? 'Backend Online' : 'Backend Offline'}
            </span>
            <button type="button" style={styles.ghostBtn} onClick={() => setShowSplash(true)}>
              Replay Splash
            </button>
          </div>
        </header>

        <section style={styles.kpiGrid}>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Live API Status</div>
            <div
              style={{
                fontSize: '20px',
                fontWeight: 700,
                marginTop: '6px',
                color: backendStatus.online ? '#34d399' : '#f87171',
              }}
            >
              {backendStatus.online ? 'Online' : 'Offline'}
            </div>
          </div>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Monitored Host</div>
            <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '6px' }}>
              {liveResult?.host ?? backendStatus.host}
            </div>
          </div>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Connections / Processes</div>
            <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '6px', color: '#38bdf8' }}>
              {liveResult
                ? `${liveResult.total_captured ?? 0} / ${liveResult.processes_scanned ?? 0}`
                : '—'}
            </div>
          </div>
          <div style={styles.kpiCard}>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>Flagged (Medium+)</div>
            <div
              style={{
                fontSize: '20px',
                fontWeight: 700,
                marginTop: '6px',
                color: liveResult && liveResult.flagged_count > 0 ? '#fbbf24' : '#34d399',
              }}
            >
              {liveResult ? liveResult.flagged_count : '—'}
            </div>
          </div>
        </section>

        <section style={styles.detailPanel}>
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: '12px',
              marginBottom: '14px',
            }}
          >
            <div>
              <div style={{ fontSize: '12px', color: '#38bdf8', fontWeight: 700 }}>
                LIVE HOST TELEMETRY
              </div>
              <h2 style={{ margin: '4px 0 0', fontSize: '20px', color: '#f8fafc' }}>
                Active Windows Processes &amp; Network Connections
              </h2>
            </div>
            <button
              type="button"
              style={styles.primaryBtn}
              onClick={scanLiveMachine}
              disabled={liveLoading}
            >
              {liveLoading ? 'Scanning Laptop...' : 'Scan My Live Laptop 🔍'}
            </button>
          </div>

          {liveError && (
            <div
              style={{
                padding: '12px 14px',
                borderRadius: '10px',
                background: 'rgba(239, 68, 68, 0.12)',
                border: '1px solid rgba(239, 68, 68, 0.4)',
                color: '#fca5a5',
                fontSize: '13px',
                marginBottom: '12px',
              }}
            >
              {liveError}
            </div>
          )}

          {!liveResult && !liveError && (
            <p style={{ margin: 0, color: '#94a3b8', fontSize: '14px' }}>
              Click <strong>Scan My Live Laptop 🔍</strong> to capture real running processes and
              active network connections from this Windows machine, normalized into OCSF v1.3+
              events and stamped with live HLC timestamps.
            </p>
          )}

          {liveResult && (
            <div style={{ display: 'grid', gap: '16px', marginTop: '12px' }}>
              <div
                style={{
                  ...styles.kpiCard,
                  borderColor: liveResult.analytics.is_anomalous
                    ? 'rgba(251, 191, 36, 0.5)'
                    : '#1e293b',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: '10px',
                    alignItems: 'center',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '11px', color: '#38bdf8', fontWeight: 700 }}>
                      TIER 2 BEHAVIORAL &amp; CONFORMAL SCORING (LIVE)
                    </div>
                    <div style={{ fontSize: '15px', fontWeight: 700, marginTop: '4px' }}>
                      Status:{' '}
                      <span
                        style={{
                          color: liveResult.analytics.is_anomalous ? '#fbbf24' : '#34d399',
                        }}
                      >
                        {liveResult.analytics.is_anomalous
                          ? 'Anomalous Window (p <= 0.05)'
                          : 'Normal Baseline'}
                      </span>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '16px', fontSize: '13px' }}>
                    <span>
                      Z-Score: <strong>{liveResult.analytics.anomaly_score}</strong>
                    </span>
                    <span>
                      Conformal p-value: <strong>{liveResult.analytics.conformal_p_value}</strong>
                    </span>
                  </div>
                </div>
                {liveResult.analytics.top_contributors.length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginTop: '10px' }}>
                    {liveResult.analytics.top_contributors.map((c) => (
                      <span key={c.feature} style={styles.pill}>
                        {c.feature}: +{c.z_score}σ
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  onClick={() => setActiveTab('processes')}
                  style={{
                    ...styles.ghostBtn,
                    borderColor: activeTab === 'processes' ? '#38bdf8' : '#334155',
                    color: activeTab === 'processes' ? '#38bdf8' : '#cbd5e1',
                  }}
                >
                  Process Lineage &amp; MITRE EDR ({(liveResult.process_events ?? []).length})
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('network')}
                  style={{
                    ...styles.ghostBtn,
                    borderColor: activeTab === 'network' ? '#38bdf8' : '#334155',
                    color: activeTab === 'network' ? '#38bdf8' : '#cbd5e1',
                  }}
                >
                  Network Sockets ({(liveResult.events ?? []).length})
                </button>
              </div>

              {activeTab === 'processes' ? (
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                    <thead>
                      <tr
                        style={{
                          textAlign: 'left',
                          color: '#94a3b8',
                          borderBottom: '1px solid #1e293b',
                        }}
                      >
                        <th style={{ padding: '8px' }}>Process (PID)</th>
                        <th style={{ padding: '8px' }}>Parent</th>
                        <th style={{ padding: '8px' }}>Command Line / Path</th>
                        <th style={{ padding: '8px' }}>MITRE / EDR</th>
                        <th style={{ padding: '8px' }}>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(liveResult.process_events ?? []).map((evt) => (
                        <tr key={evt.event_id} style={{ borderBottom: '1px solid #0f172a' }}>
                          <td style={{ padding: '8px', color: '#f8fafc', fontWeight: 600 }}>
                            {evt.actor?.process_name ?? 'unknown'} ({evt.actor?.pid ?? 0})
                          </td>
                          <td style={{ padding: '8px', color: '#cbd5e1' }}>
                            {evt.attributes?.parent_name ?? '—'}
                          </td>
                          <td
                            style={{
                              padding: '8px',
                              color: '#94a3b8',
                              maxWidth: '380px',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={evt.actor?.command_line ?? ''}
                          >
                            {evt.actor?.command_line || evt.file_path || '—'}
                          </td>
                          <td style={{ padding: '8px', color: '#38bdf8' }}>
                            {evt.attributes?.mitre_techniques ||
                              (evt.attributes?.has_external_socket === 'true'
                                ? 'External Socket'
                                : '—')}
                          </td>
                          <td
                            style={{
                              padding: '8px',
                              fontWeight: 600,
                              color:
                                evt.severity >= 5
                                  ? '#f87171'
                                  : evt.severity >= 4
                                    ? '#fb923c'
                                    : evt.severity >= 3
                                      ? '#fbbf24'
                                      : '#34d399',
                            }}
                          >
                            {evt.severity >= 5
                              ? 'CRITICAL'
                              : evt.severity >= 4
                                ? 'HIGH'
                                : evt.severity >= 3
                                  ? 'MEDIUM'
                                  : 'INFO'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                    <thead>
                      <tr
                        style={{
                          textAlign: 'left',
                          color: '#94a3b8',
                          borderBottom: '1px solid #1e293b',
                        }}
                      >
                        <th style={{ padding: '8px' }}>Process (PID)</th>
                        <th style={{ padding: '8px' }}>Proto / State</th>
                        <th style={{ padding: '8px' }}>Local → Remote</th>
                        <th style={{ padding: '8px' }}>HLC (lc)</th>
                        <th style={{ padding: '8px' }}>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(liveResult.events ?? []).map((evt) => (
                        <tr key={evt.event_id} style={{ borderBottom: '1px solid #0f172a' }}>
                          <td style={{ padding: '8px', color: '#f8fafc', fontWeight: 600 }}>
                            {evt.actor?.process_name ?? 'unknown'} ({evt.actor?.pid ?? 0})
                          </td>
                          <td style={{ padding: '8px', color: '#cbd5e1' }}>
                            {evt.attributes?.protocol} • {evt.attributes?.state}
                          </td>
                          <td style={{ padding: '8px', color: '#94a3b8' }}>
                            {evt.src_endpoint?.ip}:{evt.src_endpoint?.port} → {evt.dst_endpoint?.ip}
                            :{evt.dst_endpoint?.port}
                          </td>
                          <td style={{ padding: '8px', color: '#38bdf8' }}>
                            lc={evt.hlc.logical_counter}
                          </td>
                          <td
                            style={{
                              padding: '8px',
                              fontWeight: 600,
                              color:
                                evt.severity >= 5
                                  ? '#f87171'
                                  : evt.severity >= 4
                                    ? '#fb923c'
                                    : evt.severity >= 3
                                      ? '#fbbf24'
                                      : '#34d399',
                            }}
                          >
                            {evt.severity >= 5
                              ? 'CRITICAL'
                              : evt.severity >= 4
                                ? 'HIGH'
                                : evt.severity >= 3
                                  ? 'MEDIUM'
                                  : 'INFO'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
