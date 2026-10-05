import React, { useState, useEffect, useRef } from 'react';
import { ShieldAlert, Activity, Users, Database, Clock, ChevronRight, Play, Square } from 'lucide-react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, AreaChart, Area } from 'recharts';
import './index.css';

function App() {
  const [anomalyData, setAnomalyData] = useState(null);
  const [timelineData, setTimelineData] = useState([]);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [isSimulating, setIsSimulating] = useState(false);
  const [eventsAnalyzed, setEventsAnalyzed] = useState(0);

  const simulationInterval = useRef(null);

  const generateRandomEvent = () => {
    // 90% normal, 10% anomaly
    const isAnomaly = Math.random() > 0.9;
    
    return {
      timestamp: new Date().toISOString(),
      user_id: "user-" + Math.floor(Math.random() * 10).toString().padStart(3, '0'),
      user_role: "developer",
      resource_id: isAnomaly ? "customer-data" : "bucket-dev",
      resource_type: "S3",
      action: "GetObject",
      source_ip: isAnomaly ? "203.0.113.50" : "10.0.0.10", // New IP for anomaly
      bytes_transferred: isAnomaly ? 8000000000 : Math.floor(Math.random() * 5000), // Massive for anomaly
      objects_accessed: isAnomaly ? 2500 : 1,
      sensitive_resource: isAnomaly,
      success: true
    };
  };

  const startSimulation = () => {
    setIsSimulating(true);
    setTimelineData([]);
    setRecentAlerts([]);
    setEventsAnalyzed(0);
    setAnomalyData(null);
    
    simulationInterval.current = setInterval(async () => {
      const payload = generateRandomEvent();
      
      try {
        const response = await fetch('http://127.0.0.1:8000/api/v1/anomaly/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        
        if (response.ok) {
          const data = await response.json();
          setEventsAnalyzed(prev => prev + 1);
          
          const timeLabel = new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute:'2-digit', second:'2-digit' });
          
          setTimelineData(prev => {
            const newData = [...prev, { time: timeLabel, score: data.anomalyScore }];
            return newData.slice(-15); // Keep last 15 points
          });

          if (data.isAnomaly) {
            setAnomalyData(data);
            setRecentAlerts(prev => {
              const newAlert = {
                id: Date.now(),
                user: data.userId,
                resource: payload.resource_id,
                score: data.anomalyScore,
                time: timeLabel,
                reason: data.explanation[0] || 'Statistical Anomaly'
              };
              return [newAlert, ...prev].slice(0, 5); // Keep top 5
            });
          } else if (!data.isAnomaly && Math.random() > 0.5) {
             // Occasionally update the live panel even if normal just to show activity
             setAnomalyData(data);
          }
        }
      } catch (error) {
        console.error("Simulation error:", error);
      }
    }, 2000); // Poll every 2 seconds
  };

  const stopSimulation = () => {
    setIsSimulating(false);
    if (simulationInterval.current) {
      clearInterval(simulationInterval.current);
    }
  };

  useEffect(() => {
    return () => stopSimulation();
  }, []);

  return (
    <div className="dashboard-container">
      <header className="header glass-card">
        <div className="logo-area">
          <ShieldAlert className="logo-icon pulse" size={32} color="#f43f5e" />
          <h1>CloudSentinel AI</h1>
        </div>
        <div className="status-badge" style={{ gap: '15px' }}>
          {isSimulating ? (
            <button onClick={stopSimulation} className="control-btn stop"><Square size={14}/> Stop Simulation</button>
          ) : (
            <button onClick={startSimulation} className="control-btn play"><Play size={14}/> Start Simulation</button>
          )}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <span className={`dot ${isSimulating ? 'active' : ''}`} style={{ backgroundColor: isSimulating ? 'var(--success-color)' : 'var(--text-secondary)' }}></span>
            {isSimulating ? 'System Active' : 'System Idle'}
          </div>
        </div>
      </header>

      <div className="grid-top">
        <div className="glass-card stat-card">
          <div className="stat-icon"><Activity size={28}/></div>
          <div className="stat-info">
            <h3>Events Analyzed</h3>
            <p className="stat-value">{eventsAnalyzed}</p>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon alert"><ShieldAlert size={28}/></div>
          <div className="stat-info">
            <h3>Critical Anomalies</h3>
            <p className="stat-value danger">{recentAlerts.length}</p>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon"><Users size={28}/></div>
          <div className="stat-info">
            <h3>Active Users</h3>
            <p className="stat-value">12</p>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon"><Database size={28}/></div>
          <div className="stat-info">
            <h3>Resources Monitored</h3>
            <p className="stat-value">3</p>
          </div>
        </div>
      </div>

      <div className="grid-main">
        <div className="glass-card chart-section">
          <h2>Risk Score Timeline</h2>
          <div className="chart-wrapper">
            {timelineData.length > 0 ? (
              <ResponsiveContainer width="100%" height={300}>
                <AreaChart data={timelineData}>
                  <defs>
                    <linearGradient id="colorScore" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.5}/>
                      <stop offset="95%" stopColor="#f43f5e" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                  <XAxis dataKey="time" stroke="#a1a1aa" axisLine={false} tickLine={false} />
                  <YAxis stroke="#a1a1aa" axisLine={false} tickLine={false} domain={[0, 100]} />
                  <Tooltip 
                    contentStyle={{ backgroundColor: 'rgba(20, 20, 20, 0.9)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: '12px', color: '#fff' }}
                    itemStyle={{ color: '#f43f5e', fontWeight: 'bold' }}
                  />
                  <Area type="monotone" dataKey="score" stroke="#f43f5e" strokeWidth={3} fillOpacity={1} fill="url(#colorScore)" isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="empty-chart">Click "Start Simulation" to stream data...</div>
            )}
          </div>
        </div>

        <div className="glass-card recent-alerts">
          <h2>Recent Critical Alerts</h2>
          <div className="alert-list">
            {recentAlerts.length === 0 && <div style={{color: '#a1a1aa', padding: '1rem'}}>No anomalies detected yet...</div>}
            {recentAlerts.map(alert => (
              <div key={alert.id} className="alert-item">
                <div className="alert-score">
                  <span className="score-badge">{alert.score}</span>
                </div>
                <div className="alert-details">
                  <h4>{alert.user}</h4>
                  <p>{alert.resource} • {alert.reason}</p>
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
      
      {anomalyData && (
        <div className="glass-card live-analysis">
          <h2>Live Isolation Forest Analysis</h2>
          <div className="analysis-grid">
            <div className="score-box">
              <h3>Risk Score</h3>
              <div className="circular-score" style={{ borderColor: anomalyData.isAnomaly ? 'var(--danger-color)' : 'var(--success-color)', color: anomalyData.isAnomaly ? 'var(--danger-color)' : 'var(--success-color)', boxShadow: anomalyData.isAnomaly ? '0 0 30px rgba(244, 63, 94, 0.3)' : '0 0 30px rgba(16, 185, 129, 0.2)' }}>
                <span>{anomalyData.anomalyScore}</span>
              </div>
              <p className="status-text critical" style={{ color: anomalyData.isAnomaly ? 'var(--danger-color)' : 'var(--success-color)' }}>
                {anomalyData.isAnomaly ? 'CRITICAL ANOMALY' : 'NORMAL ACTIVITY'}
              </p>
            </div>
            <div className="explanation-box">
              <h3>Detection Evidence</h3>
              <ul>
                {anomalyData.explanation.length > 0 ? (
                  anomalyData.explanation.map((reason, idx) => (
                    <li key={idx}>
                      <ShieldAlert size={18} className="li-icon" />
                      {reason}
                    </li>
                  ))
                ) : (
                  <li style={{ borderLeftColor: 'var(--success-color)', background: 'rgba(16, 185, 129, 0.05)' }}>
                     <Activity size={18} color="var(--success-color)" />
                     Behavior conforms to user baseline.
                  </li>
                )}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
