import React, { useState, useEffect, useCallback } from 'react'

export default function App() {
  const [healthStatus, setHealthStatus] = useState({ status: 'checking', service: '' })
  const [telemetry, setTelemetry] = useState([])
  const [incidents, setIncidents] = useState([])
  const [registeredCollectors, setRegisteredCollectors] = useState([])
  const [topology, setTopology] = useState({ nodes: [], edges: [] })
  const [lastUpdated, setLastUpdated] = useState(null)
  const [activeTab, setActiveTab] = useState('overview') // 'overview', 'incidents', 'collectors', 'privacy', 'topology'

  // Connection transport status: 'Live', 'Reconnecting', or 'Polling'
  const [connectionStatus, setConnectionStatus] = useState('Polling')

  // Dashboard viewer session token (strictly sessionStorage or env, never localStorage or URLs)
  const [dashboardToken, setDashboardToken] = useState(() => {
    return sessionStorage.getItem('data_cat_dashboard_token') || (import.meta.env.VITE_DASHBOARD_TOKEN || '')
  })
  const [tokenInput, setTokenInput] = useState('')

  // REST fetching routine across all tenant-authorized endpoints
  const fetchData = useCallback(async () => {
    const headers = dashboardToken ? { 'Authorization': `Bearer ${dashboardToken}` } : {}

    try {
      // 1. Backend Service Health
      const healthRes = await fetch('/health')
      if (healthRes.ok) {
        const h = await healthRes.json()
        setHealthStatus(h)
      } else {
        setHealthStatus({ status: 'offline', service: 'unreachable' })
      }

      // 2. Telemetry Stream
      const telRes = await fetch('/api/v1/telemetry?limit=50', { headers })
      if (telRes.ok) {
        const t = await telRes.json()
        setTelemetry(t.events || [])
      }

      // 3. Correlated Incidents & AIOps
      const incRes = await fetch('/api/v1/incidents?limit=20', { headers })
      if (incRes.ok) {
        const i = await incRes.json()
        setIncidents(i.incidents || [])
      }

      // 4. Collector Fleet Status
      const colRes = await fetch('/api/v1/collectors', { headers })
      if (colRes.ok) {
        const c = await colRes.json()
        setRegisteredCollectors(c.collectors || [])
      }

      // 5. Service Dependency Topology
      const topoRes = await fetch('/api/v1/topology', { headers })
      if (topoRes.ok) {
        const tp = await topoRes.json()
        setTopology(tp || { nodes: [], edges: [] })
      }

      setLastUpdated(new Date().toLocaleTimeString())
    } catch (_) {
      setHealthStatus({ status: 'error', service: 'connection refused' })
    }
  }, [dashboardToken])

  // Dual-transport management: WebSocket with automatic REST polling fallback
  useEffect(() => {
    let isMounted = true
    let ws = null
    let reconnectTimeout = null
    let pollInterval = null

    // Initial sync
    fetchData()

    // Real-time WebSocket connection routine using short-lived single-use ticket
    const connectWs = async () => {
      if (!isMounted) return

      if (!dashboardToken) {
        setConnectionStatus('Polling')
        return
      }

      try {
        // Request single-use 30s ticket using bearer dashboard token
        const ticketRes = await fetch('/api/v1/auth/ws-ticket', {
          method: 'POST',
          headers: { 'Authorization': `Bearer ${dashboardToken}` },
        })

        if (!ticketRes.ok) {
          if (isMounted) setConnectionStatus('Polling')
          return
        }

        const data = await ticketRes.json()
        const ticket = data.ticket
        if (!isMounted || !ticket) return

        // Form WebSocket URL (never uses dashboard token in URL, only short-lived single-use ticket)
        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
        const host = window.location.host
        const wsUrl = `${proto}//${host}/ws/telemetry?ticket=${encodeURIComponent(ticket)}`

        ws = new WebSocket(wsUrl)

        ws.onopen = () => {
          if (!isMounted) {
            ws.close()
            return
          }
          setConnectionStatus('Live')
        }

        ws.onmessage = (evt) => {
          if (!isMounted) return
          try {
            const payload = JSON.parse(evt.data)
            if (payload.type === 'telemetry' && payload.event) {
              setTelemetry((prev) => {
                if (prev.some((e) => e.event_id === payload.event.event_id)) return prev
                return [payload.event, ...prev.slice(0, 49)]
              })
              setLastUpdated(new Date().toLocaleTimeString())
            } else if (payload.type === 'incident' && payload.incident) {
              setIncidents((prev) => {
                const filtered = prev.filter((i) => i.incident_id !== payload.incident.incident_id)
                return [payload.incident, ...filtered.slice(0, 19)]
              })
              setLastUpdated(new Date().toLocaleTimeString())
            }
          } catch (_) {
            // Safe ignore of malformed frames
          }
        }

        ws.onerror = () => {
          if (isMounted) setConnectionStatus('Polling')
        }

        ws.onclose = () => {
          if (!isMounted) return
          setConnectionStatus('Reconnecting')
          // Safely reconnect with a FRESH single-use ticket after 5s backoff
          reconnectTimeout = setTimeout(() => {
            if (isMounted) connectWs()
          }, 5000)
        }
      } catch (_) {
        if (isMounted) {
          setConnectionStatus('Polling')
          reconnectTimeout = setTimeout(() => {
            if (isMounted) connectWs()
          }, 10000)
        }
      }
    }

    connectWs()

    // Fallback REST polling: every 1 second to sync collector liveness and guarantee data availability
    pollInterval = setInterval(fetchData, 1000)

    return () => {
      isMounted = false
      if (ws) {
        ws.onclose = null
        ws.close()
      }
      if (reconnectTimeout) clearTimeout(reconnectTimeout)
      if (pollInterval) clearInterval(pollInterval)
    }
  }, [dashboardToken, fetchData])

  // Derive latest metric points
  const latestEvents = {}
  telemetry.forEach(evt => {
    if (!latestEvents[evt.metric_name]) {
      latestEvents[evt.metric_name] = evt
    }
  })

  // Derive collectors map
  const collectorsMap = {}
  telemetry.forEach(evt => {
    if (!collectorsMap[evt.collector_id]) {
      collectorsMap[evt.collector_id] = {
        collector_id: evt.collector_id,
        tenant_id: evt.tenant_id,
        source_id: evt.source_id,
        last_seen: evt.event_timestamp,
        last_health: evt.health_state,
      }
    }
  })
  const discoveredCollectors = Object.values(collectorsMap)
  const activeFleet = registeredCollectors.length > 0 ? registeredCollectors : discoveredCollectors

  // Derive composite system health based on collector liveness, incidents, and metric thresholds
  const currentHealth = (() => {
    if (telemetry.length === 0) return 'Good'

    // If any registered collector is offline, system health is Poor
    const hasOfflineCollector = activeFleet.some(c => c.status === 'offline')
    if (hasOfflineCollector) return 'Poor'

    // If critical incident is active
    if (incidents.some(i => i.severity === 'critical')) return 'Poor'

    const cpu = latestEvents['cpu_usage_percent']?.metric_value ?? 0
    const mem = latestEvents['memory_usage_percent']?.metric_value ?? 0
    const disk = latestEvents['disk_usage_percent']?.metric_value ?? 0
    const maxVal = Math.max(cpu, mem, disk)

    if (maxVal >= 90) return 'Poor'
    if (maxVal >= 75) return 'Fair'
    if (maxVal >= 50) return 'Good'
    return 'Excellent'
  })()

  // Metric series for mini charts
  const getMetricHistory = (name) => {
    return telemetry
      .filter(e => e.metric_name === name)
      .slice(0, 15)
      .reverse()
      .map(e => e.metric_value)
  }

  const cpuHistory = getMetricHistory('cpu_usage_percent')
  const memHistory = getMetricHistory('memory_usage_percent')
  const diskHistory = getMetricHistory('disk_usage_percent')

  return (
    <div className="container">
      {/* Header */}
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem', borderBottom: '1px solid var(--border-color)', paddingBottom: '1rem', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <h1 style={{ fontSize: '1.6rem', fontWeight: 700, letterSpacing: '-0.5px' }}>DATA CAT</h1>
            <span className="badge badge-good">Privacy-First AIOps</span>
          </div>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', marginTop: '0.2rem' }}>
            Smart Observability Console · Customer Tier Redaction · Central SaaS Intelligence
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '1.25rem', flexWrap: 'wrap' }}>
          {/* Connection Status Indicator */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <span
              className={`badge ${
                connectionStatus === 'Live'
                  ? 'badge-excellent'
                  : connectionStatus === 'Reconnecting'
                  ? 'badge-fair'
                  : 'badge-good'
              }`}
              style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', textTransform: 'none', fontSize: '0.8rem', padding: '0.3rem 0.75rem' }}
            >
              <span style={{ fontSize: '0.65rem' }}>
                {connectionStatus === 'Live' ? '●' : connectionStatus === 'Reconnecting' ? '◌' : '○'}
              </span>
              <span>{connectionStatus}</span>
            </span>
          </div>

          <div style={{ textAlign: 'right', fontSize: '0.85rem' }}>
            <div>
              Backend:{' '}
              <span style={{ color: healthStatus.status === 'ok' ? '#10b981' : '#ef4444', fontWeight: 600 }}>
                {healthStatus.status.toUpperCase()}
              </span>
            </div>
            <div style={{ color: 'var(--text-muted)' }}>Updated: {lastUpdated || 'Connecting...'}</div>
          </div>

          <button
            onClick={fetchData}
            style={{
              background: '#2563eb',
              color: '#fff',
              border: 'none',
              padding: '0.45rem 0.9rem',
              borderRadius: '6px',
              cursor: 'pointer',
              fontWeight: 500,
              fontSize: '0.85rem',
            }}
          >
            Refresh
          </button>
        </div>
      </header>

      {/* Session Authentication Bar */}
      {!dashboardToken ? (
        <div style={{
          background: '#0f172a',
          border: '1px solid #38bdf8',
          borderRadius: '8px',
          padding: '0.85rem 1.25rem',
          marginBottom: '1.5rem',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '1rem',
          flexWrap: 'wrap',
        }}>
          <div>
            <strong style={{ color: '#38bdf8', fontSize: '0.92rem' }}>Viewer Authentication Required:</strong>
            <span style={{ color: 'var(--text-muted)', fontSize: '0.85rem', marginLeft: '0.5rem' }}>
              Enter your tenant dashboard token to stream live telemetry, incidents, and topology.
            </span>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (tokenInput.trim()) {
                sessionStorage.setItem('data_cat_dashboard_token', tokenInput.trim())
                setDashboardToken(tokenInput.trim())
                setTokenInput('')
              }
            }}
            style={{ display: 'flex', gap: '0.5rem' }}
          >
            <input
              type="password"
              placeholder="dcat_dash_..."
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              style={{
                background: '#1e293b',
                border: '1px solid var(--border-color)',
                color: '#fff',
                padding: '0.4rem 0.75rem',
                borderRadius: '5px',
                fontSize: '0.85rem',
                width: '260px',
              }}
            />
            <button
              type="submit"
              style={{
                background: '#0284c7',
                color: '#fff',
                border: 'none',
                padding: '0.4rem 0.9rem',
                borderRadius: '5px',
                cursor: 'pointer',
                fontWeight: 600,
                fontSize: '0.85rem',
              }}
            >
              Connect
            </button>
          </form>
        </div>
      ) : (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'flex-end',
          gap: '0.75rem',
          marginBottom: '1rem',
          fontSize: '0.82rem',
        }}>
          <span style={{ color: '#10b981', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
            <span>●</span> Authenticated Viewer Session Active
          </span>
          <button
            onClick={() => {
              sessionStorage.removeItem('data_cat_dashboard_token')
              setDashboardToken('')
            }}
            style={{
              background: 'transparent',
              border: '1px solid var(--border-color)',
              color: 'var(--text-muted)',
              padding: '0.2rem 0.55rem',
              borderRadius: '4px',
              cursor: 'pointer',
              fontSize: '0.75rem',
            }}
          >
            Disconnect
          </button>
        </div>
      )}

      {/* Navigation Tabs across 5 Functional Sections */}
      <nav style={{ display: 'flex', gap: '0.5rem', marginBottom: '1.5rem', flexWrap: 'wrap' }}>
        {[
          { id: 'overview', label: '1. Overview' },
          { id: 'incidents', label: `2. Incidents & AIOps (${incidents.length})` },
          { id: 'collectors', label: `3. Collector Fleet (${activeFleet.length})` },
          { id: 'privacy', label: '4. Privacy Center' },
          { id: 'topology', label: `5. Service Dependency Map (${topology?.nodes?.length || 0})` },
        ].map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            style={{
              padding: '0.5rem 1rem',
              background: activeTab === tab.id ? '#1e293b' : 'transparent',
              color: activeTab === tab.id ? '#38bdf8' : 'var(--text-muted)',
              border: activeTab === tab.id ? '1px solid #38bdf8' : '1px solid transparent',
              borderRadius: '6px',
              cursor: 'pointer',
              fontWeight: 600,
              fontSize: '0.88rem',
            }}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      {/* SECTION 1: OVERVIEW */}
      {activeTab === 'overview' && (
        <>
          {/* Four Health States Bar */}
          <div className="card">
            <div className="card-title">
              <span>Overall System Health Classification</span>
              <span className={`badge badge-${currentHealth.toLowerCase()}`}>
                Current: {currentHealth}
              </span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.75rem', marginTop: '0.5rem' }}>
              {[
                { state: 'Excellent', desc: 'Collectors active; all metrics well within statistical baseline.' },
                { state: 'Good', desc: 'Stable operations; minor non-critical variations detected.' },
                { state: 'Fair', desc: 'Elevated resource utilization or active correlation warnings.' },
                { state: 'Poor', desc: 'Critical metric deviation or collector offline.' },
              ].map(item => {
                const isActive = currentHealth.toLowerCase() === item.state.toLowerCase()
                return (
                  <div
                    key={item.state}
                    style={{
                      padding: '0.75rem',
                      borderRadius: '6px',
                      background: isActive ? 'rgba(59, 130, 246, 0.15)' : '#0f172a',
                      border: isActive ? '2px solid #3b82f6' : '1px solid var(--border-color)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                      <span className={`badge badge-${item.state.toLowerCase()}`}>{item.state}</span>
                      {isActive && <span style={{ fontSize: '0.75rem', color: '#60a5fa' }}>● ACTIVE</span>}
                    </div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.5rem' }}>
                      {item.desc}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>

          {/* Metric KPI Cards */}
          <div className="grid-4">
            <div className="card">
              <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>CPU Utilization</div>
              <div className="metric-value">
                {latestEvents['cpu_usage_percent'] ? `${latestEvents['cpu_usage_percent'].metric_value}%` : '—'}
              </div>
              <Sparkline data={cpuHistory} color="#38bdf8" />
            </div>

            <div className="card">
              <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>Memory Utilization</div>
              <div className="metric-value">
                {latestEvents['memory_usage_percent'] ? `${latestEvents['memory_usage_percent'].metric_value}%` : '—'}
              </div>
              <Sparkline data={memHistory} color="#818cf8" />
            </div>

            <div className="card">
              <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>Disk Utilization</div>
              <div className="metric-value">
                {latestEvents['disk_usage_percent'] ? `${latestEvents['disk_usage_percent'].metric_value}%` : '—'}
              </div>
              <Sparkline data={diskHistory} color="#34d399" />
            </div>

            <div className="card">
              <div style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>Network Sent / Recv</div>
              <div className="metric-value" style={{ fontSize: '1.25rem' }}>
                Out: {formatBytes(latestEvents['network_bytes_sent']?.metric_value)}
              </div>
              <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginTop: '0.4rem' }}>
                In: {formatBytes(latestEvents['network_bytes_recv']?.metric_value)}
              </div>
            </div>
          </div>

          {/* Recent Ingested Telemetry Feed */}
          <div className="card">
            <div className="card-title">Recent Ingested Telemetry Feed (Allow-Listed Metadata Only)</div>
            {telemetry.length === 0 ? (
              <div style={{ padding: '1.5rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.9rem' }}>
                No telemetry events received yet. Start the collector (<code>python -m collector.agent</code>) to stream live metrics.
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Event ID</th>
                      <th>Timestamp (UTC)</th>
                      <th>Source ID (Masked)</th>
                      <th>Metric</th>
                      <th>Observed Value</th>
                      <th>State</th>
                      <th>Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {telemetry.slice(0, 10).map(evt => (
                      <tr key={evt.event_id}>
                        <td style={{ fontFamily: 'monospace', color: '#38bdf8' }}>{evt.event_id}</td>
                        <td style={{ fontSize: '0.82rem', whiteSpace: 'nowrap' }}>
                          {typeof evt.event_timestamp === 'string'
                            ? evt.event_timestamp.replace('T', ' ').slice(0, 19) + ' UTC'
                            : evt.event_timestamp}
                        </td>
                        <td style={{ fontFamily: 'monospace', fontSize: '0.82rem', color: '#cbd5e1' }}>{evt.source_id}</td>
                        <td><code>{evt.metric_name}</code></td>
                        <td style={{ fontWeight: 600 }}>
                          {evt.metric_name?.startsWith('network_bytes')
                            ? `${formatBytes(evt.metric_value)} (${Math.round(evt.metric_value).toLocaleString()} B)`
                            : evt.metric_name?.includes('percent')
                            ? `${evt.metric_value}%`
                            : evt.metric_value}
                        </td>
                        <td><span className={`badge badge-${evt.health_state.toLowerCase()}`}>{evt.health_state}</span></td>
                        <td style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>{evt.alert_summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {/* SECTION 2: INCIDENTS & AIOPS */}
      {activeTab === 'incidents' && (
        <div className="card">
          <div className="card-title">
            <span>Correlated Incidents & Advanced AIOps</span>
            <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Rolling Z-Score (σ ≥ 2.5) · Upstream Root-Cause Analysis</span>
          </div>

          {incidents.length === 0 ? (
            <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.92rem' }}>
              {telemetry.length === 0
                ? 'Waiting for telemetry — incident analysis is not yet available.'
                : 'No active incidents detected.'}
            </div>
          ) : (
            incidents.map(inc => {
              const topoAnalysis = inc.details?.topology_analysis
              const likelyCauseRaw = inc.details?.likely_cause || topoAnalysis?.likely_upstream_cause

              const affectedService = topoAnalysis?.incident_service || topoAnalysis?.likely_upstream_cause || inc.details?.anomalies?.[0]?.source_id || 'Unknown'
              const blastRadius = topoAnalysis?.blast_radius || topoAnalysis?.estimated_blast_radius || []
              const riskScore = topoAnalysis?.risk_score !== undefined ? topoAnalysis.risk_score : null
              const riskLevel = topoAnalysis?.risk_level || (riskScore !== null ? (riskScore >= 0.8 ? 'CRITICAL' : riskScore >= 0.5 ? 'ELEVATED' : 'MODERATE') : 'NOMINAL')

              const likelyCause = typeof likelyCauseRaw === 'object' && likelyCauseRaw !== null ? likelyCauseRaw : (
                typeof likelyCauseRaw === 'string' ? {
                  upstream_service: likelyCauseRaw,
                  anomaly_metric: inc.details?.anomalies?.[0]?.metric_name || 'telemetry',
                  time_delta_seconds: topoAnalysis?.evidence?.[0]?.time_lead_seconds ?? 0,
                  graph_distance: topoAnalysis?.evidence?.[0]?.graph_distance ?? 1,
                  dependency_path: topoAnalysis?.evidence?.[0]?.dependency_path
                    ? (Array.isArray(topoAnalysis.evidence[0].dependency_path) ? topoAnalysis.evidence[0].dependency_path : topoAnalysis.evidence[0].dependency_path.split(' -> '))
                    : [likelyCauseRaw],
                } : null
              )

              return (
                <div
                  key={inc.incident_id}
                  style={{
                    background: '#0f172a',
                    border: inc.severity === 'critical' ? '1px solid #ef4444' : '1px solid #f59e0b',
                    borderRadius: '8px',
                    padding: '1.25rem',
                    marginBottom: '1.25rem',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                      <span className={`badge badge-${inc.severity === 'critical' ? 'poor' : 'fair'}`}>
                        {inc.severity.toUpperCase()}
                      </span>
                      <strong style={{ fontSize: '1.1rem' }}>{inc.title}</strong>
                    </div>
                    <span style={{ fontSize: '0.82rem', color: 'var(--text-muted)', fontFamily: 'monospace' }}>
                      ID: {inc.incident_id}
                    </span>
                  </div>

                  <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '0.4rem' }}>
                    Started: {inc.started_at} · Last Seen: {inc.last_seen_at} · Tenant: {inc.tenant_id}
                  </div>

                  {/* Phase 5 Topological Analysis & Risk Score */}
                  {topoAnalysis && (
                    <div style={{
                      background: '#1e293b',
                      borderLeft: '4px solid #38bdf8',
                      borderRadius: '4px',
                      padding: '0.85rem 1rem',
                      marginTop: '0.85rem',
                      fontSize: '0.88rem',
                    }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                        <div>
                          <strong>Affected Service:</strong> <code>{affectedService}</code>
                        </div>
                        {riskScore !== null && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                            <span>Risk Score: <strong>{riskScore} / 1.0</strong></span>
                            <span className={`badge badge-${riskScore >= 0.8 ? 'poor' : riskScore >= 0.5 ? 'fair' : 'good'}`}>
                              {riskLevel}
                            </span>
                          </div>
                        )}
                      </div>

                      <div style={{ marginTop: '0.5rem', color: '#cbd5e1' }}>
                        <strong>Downstream Blast Radius ({blastRadius.length} services):</strong>{' '}
                        {blastRadius.length > 0 ? (
                          blastRadius.map((s, idx) => (
                            <span key={idx} style={{ background: '#0f172a', padding: '0.15rem 0.45rem', borderRadius: '4px', margin: '0 0.2rem', fontFamily: 'monospace' }}>
                              {s}
                            </span>
                          ))
                        ) : (
                          <em style={{ color: 'var(--text-muted)' }}>None (leaf service)</em>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Phase 5 Explainable Likely Upstream Cause */}
                  {likelyCause && (
                    <div style={{
                      background: 'rgba(239, 68, 68, 0.1)',
                      border: '1px solid rgba(239, 68, 68, 0.3)',
                      borderRadius: '6px',
                      padding: '0.85rem 1rem',
                      marginTop: '0.85rem',
                      fontSize: '0.88rem',
                    }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: '#f87171', fontWeight: 600 }}>
                        <span>⚡ Diagnostic Hypothesis (Candidate Upstream Contributor — Unconfirmed):</span>
                      </div>
                      <div style={{ marginTop: '0.4rem', color: '#fca5a5' }}>
                        Upstream service <strong>{likelyCause.upstream_service}</strong> showed anomaly in <code>{likelyCause.anomaly_metric}</code>{' '}
                        ({likelyCause.time_delta_seconds}s prior to this event, {likelyCause.graph_distance} hop(s) away).
                      </div>
                      <div style={{ marginTop: '0.25rem', fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                        <strong>Propagation Path:</strong> {Array.isArray(likelyCause.dependency_path) ? likelyCause.dependency_path.join(' → ') : likelyCause.dependency_path}
                      </div>
                    </div>
                  )}

                  {/* Recommendations */}
                  {inc.details?.recommendations && inc.details.recommendations.length > 0 && (
                    <div style={{ marginTop: '1rem' }}>
                      <div style={{ fontSize: '0.88rem', fontWeight: 600, color: '#93c5fd', marginBottom: '0.4rem' }}>
                        Statistical Diagnostic Recommendations
                      </div>
                      {inc.details.recommendations.map((rec, idx) => (
                        <div
                          key={idx}
                          style={{
                            background: '#1e293b',
                            padding: '0.75rem',
                            borderRadius: '4px',
                            marginBottom: '0.4rem',
                            fontSize: '0.84rem',
                          }}
                        >
                          <div>
                            <strong>Metric:</strong> <code>{rec.affected_metric}</code> | <strong>Observed:</strong>{' '}
                            <span style={{ color: '#f87171', fontWeight: 700 }}>{rec.observed_value}</span> (Baseline Mean: {rec.baseline_value})
                          </div>
                          <div style={{ marginTop: '0.25rem', color: '#cbd5e1' }}>
                            <strong>Reason:</strong> {rec.reason}
                          </div>
                          <div style={{ marginTop: '0.25rem', color: '#fde047' }}>
                            <em>{rec.hypothesis}</em>
                          </div>
                          <div style={{ marginTop: '0.25rem', color: '#86efac' }}>
                            <strong>Suggested Investigation:</strong> {rec.suggested_action}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )
            })
          )}
        </div>
      )}

      {/* SECTION 3: COLLECTOR FLEET */}
      {activeTab === 'collectors' && (
        <div className="card">
          <div className="card-title">Registered & Monitored Collector Fleet (Liveness Status)</div>
          {activeFleet.length === 0 ? (
            <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.9rem' }}>
              No active collectors registered yet. Launch <code>python -m collector.agent</code> to send heartbeats and stream telemetry.
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table>
                <thead>
                  <tr>
                    <th>Collector ID</th>
                    <th>Tenant ID</th>
                    <th>Last Seen (UTC)</th>
                    <th>Liveness Status</th>
                    <th>Heartbeat Cadence</th>
                  </tr>
                </thead>
                <tbody>
                  {activeFleet.map(c => (
                    <tr key={c.collector_id}>
                      <td style={{ fontFamily: 'monospace', color: '#38bdf8' }}>{c.collector_id}</td>
                      <td>{c.tenant_id}</td>
                      <td>{c.last_seen}</td>
                      <td>
                        <span className={`badge badge-${c.status === 'online' ? 'excellent' : 'poor'}`}>
                          {c.status ? c.status.toUpperCase() : 'ONLINE'}
                        </span>
                      </td>
                      <td><span style={{ color: '#10b981' }}>10s cadence · 60s timeout</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="notice-box">
            <strong>Heartbeat &amp; 60-Second Offline Rule:</strong> Monitored collectors transmit a lightweight heartbeat every 10 seconds via <code>POST /api/v1/collectors/heartbeat</code>. If no heartbeat or telemetry is recorded for &gt; 60 seconds, status automatically shifts to <code>OFFLINE</code> upon query.
          </div>
        </div>
      )}

      {/* SECTION 4: PRIVACY CENTER */}
      {activeTab === 'privacy' && (
        <div className="card">
          <div className="card-title">Privacy Center &amp; Cryptographic Egress Proof</div>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', marginBottom: '1.25rem' }}>
            DATA CAT enforces strict privacy boundaries: raw host logs, environment variables, credentials, and network configurations are strictly quarantined within the customer-tier collector.
          </p>

          {/* Privacy Architecture: Tier 1 vs Tier 2 */}
          <div className="grid-2">
            <div>
              <div style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '0.5rem', color: '#f87171' }}>
                Tier 1: Quarantined Locally (Never Sent)
              </div>
              <pre className="code-block" style={{ color: '#fca5a5' }}>
{`// Kept in local SQLite & memory only (Strictly Blocked):
{
  "raw_hostname": "CORP-NODE-PRD-01",
  "raw_interfaces": ["192.168.1.12", "10.0.0.5"],
  "process_env": { "DB_PASSWORD": "***", "JWT_SECRET": "***" },
  "raw_logs": "DEBUG [Auth] User login token: eyJhbGciOi...",
  "unfiltered_system_metrics": { ... }
}`}
              </pre>
            </div>

            <div>
              <div style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: '0.5rem', color: '#86efac' }}>
                Tier 2: Received by SaaS (Allow-Listed Metadata)
              </div>
              <pre className="code-block" style={{ color: '#a7f3d0' }}>
{telemetry.length > 0
  ? JSON.stringify(telemetry[0], null, 2)
  : `{\n  "status": "Awaiting outbound telemetry event..."\n}`}
              </pre>
            </div>
          </div>

          {/* Explicit Allow-List Registry */}
          <div style={{ marginTop: '1.5rem' }}>
            <div style={{ fontSize: '0.95rem', fontWeight: 600, marginBottom: '0.5rem', color: '#93c5fd' }}>
              Enforced Outbound Metadata Allow-List (11 Approved Fields)
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.5rem' }}>
              {[
                'event_id (UUID)',
                'tenant_id (Authoritative)',
                'collector_id (Scoped)',
                'source_id (Pseudonymized)',
                'event_timestamp (UTC ISO)',
                'event_type (metric / heartbeat)',
                'severity (info / warn / crit)',
                'metric_name (allow-listed)',
                'metric_value (float)',
                'health_state (4-state)',
                'alert_summary (scrubbed text)',
              ].map(f => (
                <div key={f} style={{ background: '#0f172a', border: '1px solid var(--border-color)', borderRadius: '4px', padding: '0.45rem 0.65rem', fontSize: '0.8rem', fontFamily: 'monospace', color: '#6ee7b7' }}>
                  ✓ {f}
                </div>
              ))}
            </div>
          </div>

          {/* Ingest Audit Records & Schema Verification Table */}
          <div style={{ marginTop: '1.5rem' }}>
            <div style={{ fontSize: '0.95rem', fontWeight: 600, marginBottom: '0.5rem', color: '#93c5fd' }}>
              Egress Verification &amp; Ingest Audit Records
            </div>
            {telemetry.length === 0 ? (
              <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>No telemetry receipts recorded yet.</p>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Event ID</th>
                      <th>Observed Timestamp</th>
                      <th>Metric</th>
                      <th>Schema Allow-List Status</th>
                      <th>Server-Side Verification Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {telemetry.slice(0, 6).map(evt => (
                      <tr key={evt.event_id}>
                        <td style={{ fontFamily: 'monospace', color: '#38bdf8' }}>{evt.event_id}</td>
                        <td style={{ fontSize: '0.82rem' }}>{evt.event_timestamp}</td>
                        <td><code>{evt.metric_name}</code></td>
                        <td><span className="badge badge-excellent">Admitted (Allow-Listed)</span></td>
                        <td><span style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>Server-side verification details unavailable in dashboard</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="notice-box">
            <strong>Customer Trust Boundary Note:</strong> Local egress audit databases (containing serialized outbound JSON and raw HTTP response codes) reside exclusively at the Tier 1 collector host (<code>data/collector_outbox.db</code>). DATA CAT never pulls raw customer audit records into SaaS to prevent accidental data exfiltration across trust boundaries.
          </div>
        </div>
      )}

      {/* SECTION 5: SERVICE DEPENDENCY MAP */}
      {activeTab === 'topology' && (
        <div className="card">
          <div className="card-title">
            <span>Service Dependency Topology Map</span>
            <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Directed Dependency Graph: A → B means A depends on B</span>
          </div>

          {(!topology.nodes || topology.nodes.length === 0) ? (
            <div style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-muted)' }}>
              <div style={{ fontSize: '1.05rem', fontWeight: 600, marginBottom: '0.4rem', color: '#cbd5e1' }}>
                No Service Dependencies Configured
              </div>
              <p style={{ fontSize: '0.88rem', maxWidth: '600px', margin: '0 auto' }}>
                Dependencies are explicitly configured per tenant to reflect true architecture without assumption or hallucination.
                Configure dependencies using the authenticated API: <code>POST /api/v1/topology</code>.
              </p>
            </div>
          ) : (
            <div>
              {/* Visual Graph Representation */}
              <div style={{
                background: '#030712',
                border: '1px solid var(--border-color)',
                borderRadius: '8px',
                padding: '1.5rem',
                marginBottom: '1.5rem',
                overflowX: 'auto',
              }}>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>
                  <strong>Directional Rule:</strong> Edges point from dependent service to dependency (<code>[Service A] ──depends on──► [Service B]</code>).
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1.5rem', alignItems: 'center', justifyContent: 'center' }}>
                  {topology.nodes.map(node => {
                    const hasActiveIncident = incidents.some(i => i.details?.topology_analysis?.incident_service === node)
                    const upstreamDeps = topology.edges.filter(e => (e.from || e.source) === node).map(e => e.to || e.target)
                    const downstreamBlast = topology.edges.filter(e => (e.to || e.target) === node).map(e => e.from || e.source)

                    return (
                      <div
                        key={node}
                        style={{
                          background: hasActiveIncident ? 'rgba(239, 68, 68, 0.15)' : '#0f172a',
                          border: hasActiveIncident ? '2px solid #ef4444' : '1px solid #38bdf8',
                          borderRadius: '8px',
                          padding: '1rem',
                          minWidth: '220px',
                          boxShadow: '0 4px 6px -1px rgba(0, 0, 0, 0.3)',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.5rem' }}>
                          <span style={{ fontWeight: 700, fontSize: '0.95rem', color: hasActiveIncident ? '#f87171' : '#38bdf8' }}>
                            {node}
                          </span>
                          {hasActiveIncident && (
                            <span className="badge badge-poor">ANOMALY</span>
                          )}
                        </div>

                        <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                          <div>
                            <strong>Depends on (Upstream):</strong>{' '}
                            {upstreamDeps.length > 0 ? upstreamDeps.join(', ') : <em style={{ color: '#64748b' }}>None (root)</em>}
                          </div>
                          <div style={{ marginTop: '0.25rem' }}>
                            <strong>Blast Radius (Downstream):</strong>{' '}
                            {downstreamBlast.length > 0 ? (
                              <span style={{ color: '#fca5a5' }}>{downstreamBlast.join(', ')}</span>
                            ) : (
                              <em style={{ color: '#64748b' }}>None (leaf)</em>
                            )}
                          </div>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>

              {/* Dependency Edges Table */}
              <div style={{ fontSize: '0.95rem', fontWeight: 600, marginBottom: '0.5rem', color: '#93c5fd' }}>
                Configured Directional Dependencies ({topology.edges.length})
              </div>
              <div style={{ overflowX: 'auto' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Dependent Service (Caller)</th>
                      <th>Relationship</th>
                      <th>Upstream Dependency (Callee)</th>
                      <th>Causal Failure Propagation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topology.edges.map((edge, idx) => {
                      const fromNode = edge.from || edge.source
                      const toNode = edge.to || edge.target
                      return (
                        <tr key={idx}>
                          <td style={{ fontWeight: 600, color: '#38bdf8' }}>{fromNode}</td>
                          <td><span style={{ color: 'var(--text-muted)' }}>── depends on ──►</span></td>
                          <td style={{ fontWeight: 600, color: '#34d399' }}>{toNode}</td>
                          <td style={{ fontSize: '0.82rem', color: '#cbd5e1' }}>
                            Failure in <strong>{toNode}</strong> will propagate downstream to <strong>{fromNode}</strong>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function Sparkline({ data, color }) {
  if (!data || data.length < 2) {
    return <div style={{ height: '32px', color: 'var(--text-muted)', fontSize: '0.75rem', marginTop: '0.5rem' }}>Awaiting trend data...</div>
  }
  const min = Math.min(...data)
  const max = Math.max(...data)
  const range = max - min || 1
  const width = 200
  const height = 36

  const points = data
    .map((val, idx) => {
      const x = (idx / (data.length - 1)) * width
      const y = height - ((val - min) / range) * (height - 8) - 4
      return `${x},${y}`
    })
    .join(' ')

  return (
    <svg width="100%" height={height} viewBox={`0 0 ${width} ${height}`} style={{ overflow: 'visible', marginTop: '0.5rem' }}>
      <polyline fill="none" stroke={color} strokeWidth="2" points={points} />
    </svg>
  )
}

function formatBytes(bytes) {
  if (bytes === undefined || bytes === null) return '—'
  if (bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`
}
