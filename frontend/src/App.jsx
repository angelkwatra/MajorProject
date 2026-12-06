import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  Activity,
  Users,
  Clock,
  RefreshCw,
  CheckCircle,
  Lock,
  Trash2,
  ExternalLink,
  Layers,
  Terminal,
  BarChart3
} from 'lucide-react';
import { XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, AreaChart, Area } from 'recharts';
import './index.css';

const API_BASE = (import.meta.env.VITE_API_BASE || 'http://127.0.0.1:8000').replace(/\/$/, '');
const ANGELONE_URL = (import.meta.env.VITE_ANGELONE_URL || 'http://127.0.0.1:8001').replace(/\/$/, '');

function App() {
  const [anomalyData, setAnomalyData] = useState(null);
  const [timelineData, setTimelineData] = useState([]);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);
  const [evalReport, setEvalReport] = useState(null);
  const [showEval, setShowEval] = useState(false);
  const [stats, setStats] = useState({
    totalEvents: 0,
    totalAnomalies: 0,
    activeUsers: 0,
    monitoredResources: 0,
    openIncidents: 0,
    frozenUsers: []
  });
  const [streamConnected, setStreamConnected] = useState(false);
  const [syncMessage, setSyncMessage] = useState('');

  const formatTimeLabel = (isoStr) => {
    try {
      const d = isoStr ? new Date(isoStr) : new Date();
      if (Number.isNaN(d.getTime())) {
        return new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
      }
      return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }
  };

  const toAlertCard = (ev) => ({
    id: ev.eventId,
    incidentId: ev.incidentId,
    user: ev.userId,
    resource: ev.resourceId || 'unknown',
    score: ev.anomalyScore,
    time: formatTimeLabel(ev.timestamp),
    source: ev.source || 'api',
    policyAction: ev.policyAction || 'BLOCK',
    dataClassification: ev.dataClassification || 'INTERNAL',
    reason: (ev.explanation && ev.explanation[0]) || 'Statistical Anomaly',
    analystVerdict: ev.analystVerdict || null
  });

  const ingestIncomingEvent = (data) => {
    if (!data) return;
    setAnomalyData(data);
    const timeLabel = formatTimeLabel(data.timestamp);

    setTimelineData((prev) => [...prev, { time: timeLabel, score: data.anomalyScore }].slice(-20));

    if (data.isAnomaly) {
      setRecentAlerts((prev) => {
        if (prev.some((item) => item.id === data.eventId)) return prev;
        return [toAlertCard(data), ...prev].slice(0, 8);
      });
    }
  };

  useEffect(() => {
    const evtSource = new EventSource(`${API_BASE}/api/v1/events/stream`);

    evtSource.addEventListener('snapshot', (e) => {
      setStreamConnected(true);
      try {
        const payload = JSON.parse(e.data);
        if (payload.stats) setStats(payload.stats);
        if (payload.incidents) {
          setIncidents(payload.incidents);
          if (payload.incidents.length > 0) {
            setSelectedIncidentId((prev) => prev || payload.incidents[0].incidentId);
          }
        }
        const events = [...(payload.events || [])].reverse();
        if (events.length > 0) {
          setTimelineData(
            events.slice(-20).map((ev) => ({
              time: formatTimeLabel(ev.timestamp),
              score: ev.anomalyScore
            }))
          );
          setAnomalyData(events[events.length - 1]);
          setRecentAlerts(events.filter((ev) => ev.isAnomaly).reverse().slice(0, 8).map(toAlertCard));
        }
      } catch (err) {
        console.error('Snapshot parse error:', err);
      }
    });

    evtSource.addEventListener('activity', (e) => {
      setStreamConnected(true);
      try {
        const payload = JSON.parse(e.data);
        if (payload.stats) setStats(payload.stats);
        if (payload.incidents) {
          setIncidents(payload.incidents);
          if (payload.event && payload.event.incidentId) {
            setSelectedIncidentId(payload.event.incidentId);
          }
        }
        if (payload.event) ingestIncomingEvent(payload.event);
      } catch (err) {
        console.error('Stream parse error:', err);
      }
    });

    evtSource.onerror = () => {
      setStreamConnected(false);
    };

    fetch(`${API_BASE}/api/v1/evaluation`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data) setEvalReport(data);
      })
      .catch(() => {});

    return () => {
      evtSource.close();
    };
  }, []);

  const clearFeed = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/events/clear`, { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        setStats(data.stats);
        setTimelineData([]);
        setRecentAlerts([]);
        setIncidents([]);
        setSelectedIncidentId(null);
        setAnomalyData(null);
        setSyncMessage('Cleared runtime feed & incidents. Learned user baselines preserved in SQLite.');
      }
    } catch {
      setSyncMessage('Could not clear feed.');
    }
  };

  const syncCloudTrail = async () => {
    setSyncMessage('Syncing CloudTrail logs...');
    try {
      const res = await fetch(`${API_BASE}/api/v1/cloudtrail/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      const data = await res.json();
      if (!res.ok) {
        setSyncMessage(data.detail || 'CloudTrail sync failed.');
      } else {
        const prefix = data.note ? `${data.note} ` : '';
        setSyncMessage(`${prefix}Synced ${data.ingested} CloudTrail events (${data.anomalies} anomalies).`);
      }
    } catch {
      setSyncMessage('Could not reach CloudSentinel ML service.');
    }
  };

  const handleFeedback = async (eventId, verdict) => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/alerts/${eventId}/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ verdict })
      });
      if (res.ok) {
        const data = await res.json();
        setRecentAlerts((prev) =>
          prev.map((a) => (a.id === eventId ? { ...a, analystVerdict: verdict } : a))
        );
        if (data.incidents) setIncidents(data.incidents);
        setStats((prev) => ({ ...prev, frozenUsers: data.frozenUsers || [] }));
      }
    } catch (err) {
      console.error('Feedback error:', err);
    }
  };

  const resolveIncident = async (incidentId) => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/incidents/${incidentId}/resolve?unfreeze_user=true`, {
        method: 'POST'
      });
      if (res.ok) {
        const data = await res.json();
        setIncidents((prev) => prev.map((inc) => (inc.incidentId === incidentId ? data.incident : inc)));
        setStats((prev) => ({ ...prev, frozenUsers: data.frozenUsers || [] }));
      }
    } catch (err) {
      console.error('Resolve error:', err);
    }
  };

  const unfreezeUser = async (userId) => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/users/${userId}/unfreeze`, { method: 'POST' });
      if (res.ok) {
        setStats((prev) => ({
          ...prev,
          frozenUsers: (prev.frozenUsers || []).filter((u) => u !== userId)
        }));
      }
    } catch (err) {
      console.error('Unfreeze error:', err);
    }
  };

  const activeIncident =
    incidents.find((inc) => inc.incidentId === selectedIncidentId) || incidents[0] || null;

  return (
    <div className="dashboard-container">
      <header className="header glass-card">
        <div className="logo-area">
          <ShieldAlert className="logo-icon pulse" size={32} color="#f43f5e" />
          <div>
            <h1>CloudSentinel AI</h1>
            <p className="subtitle">Persistent UEBA, Incident Correlation &amp; Pre-Fetch SOAR Guard</p>
          </div>
        </div>
        <div className="header-controls">
          <a
            href={ANGELONE_URL}
            target="_blank"
            rel="noreferrer"
            className="control-btn play"
            style={{ textDecoration: 'none' }}
          >
            <ExternalLink size={14} /> Open AngelOne App
          </a>
          <button onClick={syncCloudTrail} className="control-btn neutral">
            <RefreshCw size={14} /> Sync CloudTrail
          </button>
          {evalReport && (
            <button onClick={() => setShowEval((s) => !s)} className="control-btn neutral">
              <BarChart3 size={14} /> {showEval ? 'Hide' : 'Show'} Model Benchmark
            </button>
          )}
          <button onClick={clearFeed} className="control-btn neutral">
            <Trash2 size={14} /> Clear Feed
          </button>
          <div className="status-badge">
            <span
              className={`dot ${streamConnected ? 'active' : ''}`}
              style={{ backgroundColor: streamConnected ? 'var(--success-color)' : 'var(--danger-color)' }}
            ></span>
            {streamConnected ? 'Live Stream (SQLite)' : 'Reconnecting...'}
          </div>
        </div>
      </header>

      {syncMessage && (
        <div className="glass-card sync-banner">
          <span>{syncMessage}</span>
          <button className="mini-btn" onClick={() => setSyncMessage('')}>Dismiss</button>
        </div>
      )}

      {stats.frozenUsers && stats.frozenUsers.length > 0 && (
        <div className="glass-card frozen-banner">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <Lock size={18} color="#f43f5e" />
            <strong>SOAR Auto-Containment Active — Frozen Accounts:</strong>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {stats.frozenUsers.map((uid) => (
              <button key={uid} className="mini-btn danger" onClick={() => unfreezeUser(uid)}>
                {uid} · Click to Unfreeze
              </button>
            ))}
          </div>
        </div>
      )}

      {showEval && evalReport && (
        <div className="glass-card">
          <h2>
            Ablation Benchmark ({evalReport.datasetSize} events: {evalReport.normalEvents} normal / {evalReport.anomalyEvents} attacks)
          </h2>
          <div className="eval-grid">
            {['isolationForestOnly', 'rulesOnly', 'combinedHybrid'].map((key) => {
              const m = evalReport[key];
              return (
                <div key={key} className="eval-card">
                  <h4>{key}</h4>
                  <p>Precision: <strong>{(m.precision * 100).toFixed(1)}%</strong> · Recall: <strong>{(m.recall * 100).toFixed(1)}%</strong></p>
                  <p>F1: <strong>{(m.f1 * 100).toFixed(1)}%</strong> · FPR: <strong>{(m.fpr * 100).toFixed(2)}%</strong></p>
                  <p className="muted-sm">Detection p50/p95: {m.p50LatencyMs}ms / {m.p95LatencyMs}ms</p>
                </div>
              );
            })}
            <div className="eval-card">
              <h4>End-to-End Response</h4>
              <p>Includes ML + Rules + Correlation + SQLite WAL</p>
              <p>p50: <strong>{evalReport.endToEndResponseLatencyMs.p50}ms</strong></p>
              <p>p95: <strong>{evalReport.endToEndResponseLatencyMs.p95}ms</strong></p>
            </div>
          </div>
        </div>
      )}

      <div className="grid-top">
        <div className="glass-card stat-card">
          <div className="stat-icon"><Activity size={28} /></div>
          <div className="stat-info">
            <h3>Events Analyzed</h3>
            <p className="stat-value">{stats.totalEvents}</p>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon alert"><ShieldAlert size={28} /></div>
          <div className="stat-info">
            <h3>Critical Anomalies</h3>
            <p className="stat-value danger">{stats.totalAnomalies}</p>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon"><Layers size={28} /></div>
          <div className="stat-info">
            <h3>Open Incidents</h3>
            <p className="stat-value">{stats.openIncidents ?? incidents.length}</p>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon"><Users size={28} /></div>
          <div className="stat-info">
            <h3>Active Identities</h3>
            <p className="stat-value">{stats.activeUsers}</p>
          </div>
        </div>
      </div>

      <div className="grid-main">
        <div className="glass-card chart-section">
          <h2>Real-Time Risk Score Timeline</h2>
          <div className="chart-wrapper">
            {timelineData.length > 0 ? (
              <ResponsiveContainer width="100%" height={300}>
                <AreaChart data={timelineData}>
                  <defs>
                    <linearGradient id="colorScore" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.5} />
                      <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                  <XAxis dataKey="time" stroke="#a1a1aa" axisLine={false} tickLine={false} />
                  <YAxis stroke="#a1a1aa" axisLine={false} tickLine={false} domain={[0, 100]} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'rgba(20, 20, 20, 0.9)',
                      border: '1px solid rgba(255,255,255,0.1)',
                      borderRadius: '12px',
                      color: '#fff'
                    }}
                    itemStyle={{ color: '#f43f5e', fontWeight: 'bold' }}
                  />
                  <Area
                    type="monotone"
                    dataKey="score"
                    stroke="#f43f5e"
                    strokeWidth={3}
                    fillOpacity={1}
                    fill="url(#colorScore)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="empty-chart">
                Trigger actions in AngelOne Pulse or click Sync CloudTrail to stream live persisted telemetry.
              </div>
            )}
          </div>
        </div>

        <div className="glass-card recent-alerts">
          <h2>Recent Critical Alerts</h2>
          <div className="alert-list">
            {recentAlerts.length === 0 && (
              <div style={{ color: '#a1a1aa', padding: '1rem' }}>No anomalies detected yet...</div>
            )}
            {recentAlerts.map((alert) => (
              <div key={alert.id} className="alert-item">
                <div className="alert-score">
                  <span className="score-badge">{alert.score}</span>
                </div>
                <div className="alert-details">
                  <h4>
                    {alert.user} <span className="pill">{alert.policyAction}</span>
                    {alert.incidentId && <span className="pill subtle">{alert.incidentId}</span>}
                  </h4>
                  <p>{alert.resource} • {alert.reason}</p>
                  <div className="alert-actions">
                    {alert.analystVerdict ? (
                      <span className="pill subtle">Verdict: {alert.analystVerdict}</span>
                    ) : (
                      <>
                        <button className="mini-btn ok" onClick={() => handleFeedback(alert.id, 'false_positive')}>
                          <CheckCircle size={12} /> Mark Safe
                        </button>
                        <button className="mini-btn danger" onClick={() => handleFeedback(alert.id, 'confirm_threat')}>
                          Confirm Threat
                        </button>
                      </>
                    )}
                  </div>
                </div>
                <div className="alert-time">
                  <Clock size={14} />
                  <span>{alert.time}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {incidents.length > 0 && (
        <div className="glass-card">
          <h2>Correlated Security Incidents &amp; Attack Timeline</h2>
          <div className="grid-main">
            <div className="alert-list">
              {incidents.map((inc) => (
                <div
                  key={inc.incidentId}
                  className={`alert-item clickable ${activeIncident && activeIncident.incidentId === inc.incidentId ? 'selected' : ''}`}
                  onClick={() => setSelectedIncidentId(inc.incidentId)}
                >
                  <div className="alert-score">
                    <span className="score-badge">{inc.maxRiskScore}</span>
                  </div>
                  <div className="alert-details">
                    <h4>
                      {inc.incidentId} · {inc.userId}
                      <span className="pill">{inc.severity}</span>
                      <span className="pill subtle">{inc.status}</span>
                    </h4>
                    <p>Stage: {inc.attackStage} • {inc.eventCount} event(s) • {inc.affectedResources.length} resource(s)</p>
                  </div>
                </div>
              ))}
            </div>

            {activeIncident && (
              <div className="incident-detail">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
                  <h3>{activeIncident.incidentId} · {activeIncident.attackStage}</h3>
                  {activeIncident.status !== 'RESOLVED' && (
                    <button className="mini-btn ok" onClick={() => resolveIncident(activeIncident.incidentId)}>
                      Resolve &amp; Unfreeze
                    </button>
                  )}
                </div>

                <p className="muted-sm" style={{ marginBottom: '0.75rem' }}>
                  <strong>Affected Resources:</strong> {activeIncident.affectedResources.join(', ')}
                </p>

                <h4 style={{ fontSize: '0.85rem', marginBottom: '0.4rem' }}>Attack Progression Timeline</h4>
                <div className="timeline-steps">
                  {(activeIncident.timeline || []).map((ev) => (
                    <div key={ev.eventId} className="timeline-step">
                      <span className="pill subtle">{formatTimeLabel(ev.timestamp)}</span>
                      <span><strong>{ev.action}</strong> ({ev.policyAction}, score {ev.anomalyScore})</span>
                      <span className="muted-sm">{ev.sourceIp} → {ev.resourceId}</span>
                    </div>
                  ))}
                </div>

                <h4 style={{ fontSize: '0.85rem', margin: '0.75rem 0 0.4rem' }}>Recommended Actions</h4>
                <ul className="rec-list">
                  {(activeIncident.recommendedActions || []).map((rec, i) => (
                    <li key={i}>{rec}</li>
                  ))}
                </ul>

                {activeIncident.containment && activeIncident.containment.mode && (
                  <div className="containment-box">
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
                      <Terminal size={14} />
                      <strong>AWS Sandbox Containment ({activeIncident.containment.mode})</strong>
                    </div>
                    <p className="muted-sm">{activeIncident.containment.note}</p>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {anomalyData && (
        <div className="glass-card live-analysis">
          <h2>
            Live Verdict &amp; Explainability ({anomalyData.userId} · {anomalyData.source || 'api'} · {anomalyData.detectionLatencyMs ?? '—'}ms)
          </h2>
          <div className="analysis-grid">
            <div className="score-box">
              <h3>Risk Score</h3>
              <div
                className="circular-score"
                style={{
                  borderColor: anomalyData.isAnomaly ? 'var(--danger-color)' : 'var(--success-color)',
                  color: anomalyData.isAnomaly ? 'var(--danger-color)' : 'var(--success-color)',
                  boxShadow: anomalyData.isAnomaly
                    ? '0 0 30px rgba(244, 63, 94, 0.3)'
                    : '0 0 30px rgba(16, 185, 129, 0.2)'
                }}
              >
                <span>{anomalyData.anomalyScore}</span>
              </div>
              <p
                className="status-text critical"
                style={{ color: anomalyData.isAnomaly ? 'var(--danger-color)' : 'var(--success-color)' }}
              >
                {anomalyData.policyAction || (anomalyData.isAnomaly ? 'BLOCK' : 'ALLOW')} ·{' '}
                {anomalyData.dataClassification || 'INTERNAL'}
              </p>
            </div>
            <div className="explanation-box">
              <h3>Detection Evidence &amp; Feature Deviations ({anomalyData.resourceId})</h3>
              <ul>
                {(anomalyData.explanation && anomalyData.explanation.length > 0) ||
                (anomalyData.featureAttributions && anomalyData.featureAttributions.length > 0) ? (
                  [...(anomalyData.explanation || []), ...(anomalyData.featureAttributions || [])].map(
                    (reason, idx) => (
                      <li key={idx}>
                        <ShieldAlert size={18} className="li-icon" />
                        {reason}
                      </li>
                    )
                  )
                ) : (
                  <li
                    style={{
                      borderLeftColor: 'var(--success-color)',
                      background: 'rgba(16, 185, 129, 0.05)'
                    }}
                  >
                    <Activity size={18} color="var(--success-color)" />
                    Behavior conforms to user baseline.
                  </li>
                )}
              </ul>
              {anomalyData.recommendedActions && anomalyData.recommendedActions.length > 0 && (
                <div style={{ marginTop: '1rem' }}>
                  <h4 style={{ fontSize: '0.85rem', color: '#a1a1aa', marginBottom: '0.35rem' }}>
                    Recommended Response
                  </h4>
                  <ul className="rec-list">
                    {anomalyData.recommendedActions.map((rec, i) => (
                      <li key={i} style={{ padding: '0.4rem 0.75rem', fontSize: '0.85rem' }}>
                        {rec}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
