import { useEffect, useState, useCallback } from 'react';
import { login, fetchAlerts, acknowledgeAlert, Alert } from './api/client';

const DEMO_SOURCE_ID = '00000000-0000-0000-0000-000000000002';

function riskColor(risk: string): string {
  switch (risk) {
    case 'CRITICAL': return '#A32D2D';
    case 'HIGH': return '#854F0B';
    case 'MEDIUM': return '#185FA5';
    default: return '#3B6D11';
  }
}

export default function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('esc_access_token'));
  const [email, setEmail] = useState('admin@esc.local');
  const [password, setPassword] = useState('Demo@SecurePass123!');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const loadAlerts = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await fetchAlerts();
      setAlerts(res.alerts);
    } catch (err) {
      console.error('Failed to load alerts', err);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  useEffect(() => {
    if (!autoRefresh || !token) return;
    const interval = setInterval(loadAlerts, 5000);
    return () => clearInterval(interval);
  }, [autoRefresh, token, loadAlerts]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginError(null);
    try {
      const res = await login(email, password);
      localStorage.setItem('esc_access_token', res.accessToken);
      localStorage.setItem('esc_refresh_token', res.refreshToken);
      setToken(res.accessToken);
    } catch (err: any) {
      setLoginError(err?.response?.data?.error?.message || 'Login failed');
    }
  }

  function handleLogout() {
    localStorage.removeItem('esc_access_token');
    localStorage.removeItem('esc_refresh_token');
    setToken(null);
    setAlerts([]);
  }

  async function handleAcknowledge(id: string) {
    await acknowledgeAlert(id);
    loadAlerts();
  }

  if (!token) {
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <form onSubmit={handleLogin} style={{ background: '#161616', padding: 32, borderRadius: 12, width: 360, border: '1px solid #2a2a2a' }}>
          <h1 style={{ fontSize: 18, fontWeight: 500, marginBottom: 4 }}>ESC · Elite Security Copilot</h1>
          <p style={{ fontSize: 13, color: '#999', marginBottom: 20 }}>Sign in to your security dashboard</p>
          <input
            type="email" value={email} onChange={(e) => setEmail(e.target.value)}
            placeholder="Email" style={inputStyle}
          />
          <input
            type="password" value={password} onChange={(e) => setPassword(e.target.value)}
            placeholder="Password" style={inputStyle}
          />
          {loginError && <p style={{ color: '#e34948', fontSize: 13, marginTop: 8 }}>{loginError}</p>}
          <button type="submit" style={buttonStyle}>Sign in</button>
          <p style={{ fontSize: 11, color: '#666', marginTop: 16 }}>
            Seeded demo account: admin@esc.local / Demo@SecurePass123!
          </p>
        </form>
      </div>
    );
  }

  return (
    <div style={{ maxWidth: 960, margin: '0 auto', padding: '24px 16px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <h1 style={{ fontSize: 18, fontWeight: 500 }}>ESC · Elite Security Copilot</h1>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
          <label style={{ fontSize: 12, color: '#999', display: 'flex', gap: 4, alignItems: 'center' }}>
            <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
            Auto-refresh
          </label>
          <button onClick={loadAlerts} style={smallButtonStyle} disabled={loading}>
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
          <button onClick={handleLogout} style={smallButtonStyle}>Sign out</button>
        </div>
      </div>

      <p style={{ fontSize: 12, color: '#666', marginBottom: 16 }}>
        Run <code>node backend/scripts/test-ingestion.js</code> to push sample malicious events through the real pipeline,
        or POST to <code>/api/v1/logs/ingest</code> with sourceId <code>{DEMO_SOURCE_ID}</code>.
      </p>

      {alerts.length === 0 && (
        <div style={{ padding: 40, textAlign: 'center', color: '#666', border: '1px dashed #333', borderRadius: 12 }}>
          No alerts yet. Ingest some log events to see the detection pipeline produce real alerts here.
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {alerts.map((alert) => (
          <div key={alert.id} style={{ background: '#161616', border: '1px solid #2a2a2a', borderRadius: 10, padding: '12px 16px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <span style={{
                  fontSize: 10, fontWeight: 500, padding: '2px 8px', borderRadius: 999,
                  background: riskColor(alert.riskLevel) + '22', color: riskColor(alert.riskLevel),
                  marginRight: 8,
                }}>
                  {alert.riskLevel}
                </span>
                <span style={{ fontWeight: 500, fontSize: 14 }}>{alert.title}</span>
              </div>
              <span style={{ fontSize: 11, color: '#666' }}>{alert.status}</span>
            </div>
            <p style={{ fontSize: 13, color: '#aaa', margin: '6px 0' }}>{alert.summary}</p>
            <div style={{ fontSize: 11, color: '#666', display: 'flex', gap: 12 }}>
              <span>conf: {alert.detection?.confidence?.toFixed?.(2)}</span>
              <span>method: {alert.detection?.method}</span>
              {alert.detection?.llmModel && <span>llm: {alert.detection.llmModel}</span>}
              <span>{new Date(alert.createdAt).toLocaleString()}</span>
            </div>
            {alert.status === 'OPEN' && (
              <button onClick={() => handleAcknowledge(alert.id)} style={{ ...smallButtonStyle, marginTop: 8 }}>
                Acknowledge
              </button>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

const inputStyle: React.CSSProperties = {
  width: '100%', padding: '8px 10px', marginBottom: 10, background: '#0a0a0a',
  border: '1px solid #333', borderRadius: 6, color: '#eee', fontSize: 14,
};

const buttonStyle: React.CSSProperties = {
  width: '100%', padding: '8px 10px', background: '#2a78d6', border: 'none',
  borderRadius: 6, color: '#fff', fontSize: 14, fontWeight: 500, cursor: 'pointer', marginTop: 4,
};

const smallButtonStyle: React.CSSProperties = {
  padding: '5px 10px', background: '#1f1f1f', border: '1px solid #333',
  borderRadius: 6, color: '#ccc', fontSize: 12, cursor: 'pointer',
};
