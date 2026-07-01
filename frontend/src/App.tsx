import React, { useEffect, useState, useRef, useCallback } from 'react';
import {
  LineChart, Line, XAxis, ResponsiveContainer, Tooltip,
} from 'recharts';
import {
  ShieldCheck, Search, Bell, Plus, Share2, Download, MoreVertical,
  CheckCircle2, Circle, Pencil, Trash2, ChevronDown, LayoutGrid,
  List, LayoutDashboard, CalendarDays, ListChecks, BarChart3, FolderKanban,
  Slack, Sparkles, Settings, ShieldAlert, KeyRound, ArrowUpRight,
} from 'lucide-react';
import {
  login,
  fetchAlerts,
  acknowledgeAlert,
  fetchDashboardStats,
  ingestLogs,
  generateMitigationPlan,
  runSandboxSimulation,
  Alert,
  DashboardStats,
} from './api/client';

const DEMO_SOURCE_ID = '00000000-0000-0000-0000-000000000002';

const weekly = [
  { day: 'M', claude: 32, gpt4: 28 },
  { day: 'T', claude: 45, gpt4: 40 },
  { day: 'W', claude: 38, gpt4: 52 },
  { day: 'T', claude: 60, gpt4: 48 },
  { day: 'F', claude: 55, gpt4: 62 },
  { day: 'S', claude: 78, gpt4: 70 },
  { day: 'S', claude: 42, gpt4: 45 },
];

const initialChecklist = [
  { id: 1, label: 'Examiner 2 sessions signalées', done: true },
  { id: 2, label: 'Lancer le balayage sandbox quotidien', done: false },
  { id: 3, label: "Clôturer l'investigation phishing INC-2291", done: false },
  { id: 4, label: 'Faire tourner les clés API compromises', done: false },
];

const initialFeed = [
  { lvl: 'INFO', txt: 'auth-service — connexion réussie uid:8841 depuis 10.4.2.19' },
  { lvl: 'WARN', txt: 'gateway-llm — pic de tokens sortants (+340%) sur session sk_prod_7a2' },
  { lvl: 'CRIT', txt: 'wks-114 — mouvement latéral détecté vers db-primary, hash 9f2a1c' },
];

const levelColor: Record<string, string> = { INFO: 'text-cyan-400', WARN: 'text-amber-400', CRIT: 'text-red-400' };

function GlassPanel({ className = '', children }: { className?: string; children: React.ReactNode }) {
  return (
    <div
      className={`rounded-2xl border border-neutral-800 bg-neutral-900/60 backdrop-blur-xl shadow-[0_0_0_1px_rgba(255,255,255,0.02)] ${className}`}
    >
      {children}
    </div>
  );
}

function NavItem({ icon: Icon, label, active = false }: { icon: React.ElementType; label: string; active?: boolean }) {
  return (
    <div
      className={`flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm cursor-pointer transition-colors ${
        active ? 'bg-neutral-100 text-neutral-900 font-medium' : 'text-neutral-400 hover:text-neutral-100 hover:bg-neutral-800/60'
      }`}
    >
      <Icon size={16} strokeWidth={2} />
      <span>{label}</span>
    </div>
  );
}

function ApprovalGauge({ pct = 82 }: { pct?: number }) {
  const r = 54;
  const c = 2 * Math.PI * r;
  const offset = c - (Math.min(pct, 100) / 100) * c;
  return (
    <svg viewBox="0 0 140 140" className="w-full h-full">
      <circle cx="70" cy="70" r={r} fill="none" stroke="#262626" strokeWidth="12" />
      <circle
        cx="70" cy="70" r={r} fill="none" stroke="#fbbf24" strokeWidth="12"
        strokeDasharray={c} strokeDashoffset={offset} strokeLinecap="round"
        transform="rotate(-90 70 70)"
        style={{ transition: 'stroke-dashoffset 1s ease' }}
      />
      <text x="70" y="66" textAnchor="middle" fontSize="22" fontWeight="700" fill="#f5f5f5" fontFamily="Space Grotesk, sans-serif">
        {pct}%
      </text>
      <text x="70" y="84" textAnchor="middle" fontSize="9" fill="#737373" fontFamily="Inter, sans-serif">
        auto-remédiation
      </text>
    </svg>
  );
}

export default function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('esc_access_token'));
  const [email, setEmail] = useState('admin@esc.local');
  const [password, setPassword] = useState('Demo@SecurePass123!');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [items, setItems] = useState(initialChecklist);
  const [feed, setFeed] = useState(initialFeed);
  const [menuOpenId, setMenuOpenId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [simulations, setSimulations] = useState([
    { id: 1, name: 'Credential Stuffing Sim', status: 'En cours', pct: 65, meta: 'Cible : auth-service · démarré il y a 3h' },
    { id: 2, name: 'Prompt Injection Sweep', status: 'Terminée', pct: 100, meta: 'Cible : llm-gateway · 12 vecteurs testés' },
    { id: 3, name: 'Ransomware Detonation', status: 'En cours', pct: 40, meta: 'Sandbox isolé · aucune propagation' },
  ]);
  const feedRef = useRef<HTMLDivElement | null>(null);

  const appendFeedEntry = useCallback((level: 'INFO' | 'WARN' | 'CRIT', text: string) => {
    setFeed((prev) => [...prev, { lvl: level, txt: text }].slice(-6));
  }, []);

  const loadDashboardData = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const [alertsResult, statsResult] = await Promise.all([fetchAlerts(), fetchDashboardStats()]);
      setAlerts(alertsResult.alerts);
      setStats(statsResult);
      if (alertsResult.alerts.length > 0) {
        const latestAlert = alertsResult.alerts[0];
        appendFeedEntry(latestAlert.riskLevel === 'CRITICAL' ? 'CRIT' : latestAlert.riskLevel === 'HIGH' ? 'WARN' : 'INFO', `${latestAlert.title} — ${latestAlert.summary}`);
      }
    } catch (err) {
      console.error('Failed to load dashboard data', err);
      setStatusMessage('Impossible de synchroniser les données du backend.');
    } finally {
      setLoading(false);
    }
  }, [appendFeedEntry, token]);

  useEffect(() => {
    if (token) {
      void loadDashboardData();
    }
  }, [loadDashboardData, token]);

  useEffect(() => {
    if (!autoRefresh || !token) return;
    const interval = setInterval(() => {
      void loadDashboardData();
    }, 8000);
    return () => clearInterval(interval);
  }, [autoRefresh, token, loadDashboardData]);

  useEffect(() => {
    if (feedRef.current) {
      feedRef.current.scrollTop = feedRef.current.scrollHeight;
    }
  }, [feed]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginError(null);
    try {
      const normalizedEmail = email.trim().toLowerCase();
      const normalizedPassword = password.replace(/\s+/g, '');
      const res = await login(normalizedEmail, normalizedPassword);
      localStorage.setItem('esc_access_token', res.accessToken);
      localStorage.setItem('esc_refresh_token', res.refreshToken);
      setToken(res.accessToken);
      setStatusMessage('Connexion réussie. Données backend chargées.');
    } catch (err: any) {
      setLoginError(err?.response?.data?.error?.message || 'Login failed');
    }
  }

  function handleLogout() {
    localStorage.removeItem('esc_access_token');
    localStorage.removeItem('esc_refresh_token');
    setToken(null);
    setAlerts([]);
    setStats(null);
    setStatusMessage(null);
  }

  async function handleAcknowledge(alertId: string) {
    try {
      await acknowledgeAlert(alertId);
      appendFeedEntry('INFO', `Alerte ${alertId.slice(0, 8)} approuvée et envoyée en réponse.`);
      await loadDashboardData();
      setStatusMessage('Alerte approuvée.');
    } catch (err) {
      console.error('Failed to acknowledge alert', err);
      setStatusMessage('Échec de l’approbation.');
    }
  }

  async function handleIngestSample() {
    try {
      const payload = {
        timestamp: new Date().toISOString(),
        rawPayload: {
          event: 'failed_login',
          source: 'demo-ui',
          details: 'Brute-force attempt observed from the dashboard',
        },
        ipAddress: '203.0.113.10',
        endpoint: '/auth/login',
        method: 'POST',
        statusCode: 401,
        userAgent: 'ESC-Dashboard/1.0',
      };
      await ingestLogs(DEMO_SOURCE_ID, [payload], true);
      appendFeedEntry('WARN', 'Ingestion de télémétrie envoyée vers le backend.');
      setStatusMessage('Événement ingéré avec succès.');
      await loadDashboardData();
    } catch (err) {
      console.error('Failed to ingest sample telemetry', err);
      setStatusMessage('L’ingestion a échoué.');
    }
  }

  async function handleRunSimulation() {
    try {
      const result = await runSandboxSimulation({
        attackVector: 'CREDENTIAL_STUFFING',
        intensity: 'HIGH',
        durationSeconds: 90,
        targetProfile: {
          appType: 'auth-service',
          exposedEndpoints: ['/login', '/oauth/token'],
          authMechanism: 'JWT + MFA',
        },
      });
      const nextSimulation = {
        id: Date.now(),
        name: 'Sandbox live simulation',
        status: 'En cours',
        pct: result?.summary ? 70 : 45,
        meta: result?.disclaimer || 'Simulation déclenchée par l’API backend',
      };
      setSimulations((prev) => [nextSimulation, ...prev].slice(0, 4));
      appendFeedEntry('INFO', `Simulation sandbox lancée: ${result?.message || 'ok'}`);
      setStatusMessage('Simulation sandbox lancée.');
    } catch (err: any) {
      console.error('Failed to run sandbox simulation', err);
      setStatusMessage(err?.response?.data?.error?.message || 'Simulation impossible.');
    }
  }

  async function handleMitigationAction(action: 'approve' | 'modify' | 'reject', alert: Alert) {
    setMenuOpenId(null);
    if (action === 'approve') {
      await handleAcknowledge(alert.id);
      return;
    }

    if (action === 'modify') {
      try {
        const plan = await generateMitigationPlan(alert as unknown as Record<string, unknown>);
        appendFeedEntry('INFO', `Plan de mitigation généré: ${plan?.summary || 'Analyse terminée'}`);
        setStatusMessage('Plan de mitigation généré.');
      } catch (err) {
        console.error('Failed to generate plan', err);
        setStatusMessage('Le plan de mitigation n’a pas pu être généré.');
      }
      return;
    }

    appendFeedEntry('WARN', `Mitigation rejetée pour ${alert.title}`);
    setStatusMessage('Mitigation rejetée localement.');
  }

  const openAlerts = alerts.filter((alert) => alert.status === 'OPEN');
  const criticalCount = alerts.filter((alert) => alert.riskLevel === 'CRITICAL').length;
  const totalLogEvents = stats?.totalLogEventsIngested ?? alerts.length;
  const shouldShowApprovalGauge = Math.min(82 + (openAlerts.length > 0 ? 4 : 0), 100);

  if (!token) {
    return (
      <div className="min-h-screen w-full bg-neutral-950 text-neutral-100 p-4 md:p-6" style={{ fontFamily: 'Inter, ui-sans-serif, system-ui' }}>
        <style>{`
          @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
          .display { font-family: 'Space Grotesk', sans-serif; }
          .mono { font-family: 'JetBrains Mono', monospace; }
        `}</style>

        <div className="mx-auto flex max-w-6xl flex-col gap-6 lg:flex-row">
          <GlassPanel className="w-full max-w-xl p-6">
            <div className="flex items-center gap-2">
              <ShieldCheck size={20} className="text-amber-400" strokeWidth={2.2} />
              <span className="display text-lg font-semibold tracking-tight">VIGIL</span>
            </div>
            <h1 className="display mt-6 text-3xl font-semibold">Elite Security Copilot</h1>
            <p className="mt-2 text-sm text-neutral-500">Connectez-vous pour piloter les alertes, ingérer des logs et lancer des simulations depuis le backend.</p>

            <form onSubmit={handleLogin} className="mt-6 flex flex-col gap-3">
              <label className="flex flex-col gap-1 text-sm text-neutral-400">
                Email
                <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} className="rounded-xl border border-neutral-800 bg-neutral-950/70 px-3 py-2 text-neutral-100 outline-none" />
              </label>
              <label className="flex flex-col gap-1 text-sm text-neutral-400">
                Mot de passe
                <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="rounded-xl border border-neutral-800 bg-neutral-950/70 px-3 py-2 text-neutral-100 outline-none" />
              </label>
              {loginError && <p className="text-sm text-amber-400">{loginError}</p>}
              <button type="submit" className="rounded-full bg-neutral-100 px-4 py-2 text-sm font-semibold text-neutral-900 transition hover:bg-white">Connexion</button>
            </form>

            <div className="mt-5 rounded-xl border border-neutral-800 bg-neutral-950/60 p-3 text-sm text-neutral-500">
              Démo: <span className="font-medium text-neutral-300">admin@esc.local</span> / <span className="font-medium text-neutral-300">Demo@SecurePass123!</span>
            </div>
          </GlassPanel>

          <GlassPanel className="flex-1 p-6">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-medium text-neutral-200">Dernier flux de pipeline</h2>
              <span className="rounded-full border border-neutral-800 px-3 py-1 text-[10px] uppercase tracking-[0.2em] text-neutral-500">Live transcript</span>
            </div>
            <pre className="mono mt-4 whitespace-pre-wrap text-[12px] leading-6 text-neutral-400">
{`=== ESC End-to-End Pipeline Test ===

[1/4] Authentification backend...
      OK. orgId=00000000-0000-0000-0000-000000000001

[2/4] Ingestion de 18 événements...
      Accepted: 18 events, 18 jobs queued

[3/4] Traitement worker... 
      ...1.5s elapsed, 8 alert(s) found so far

[4/4] Final alert count: 8

✓ End-to-end pipeline test PASSED.`}
            </pre>
          </GlassPanel>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen w-full bg-neutral-950 text-neutral-100 p-4 md:p-6" style={{ fontFamily: 'Inter, ui-sans-serif, system-ui' }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
        .display { font-family: 'Space Grotesk', sans-serif; }
        .mono { font-family: 'JetBrains Mono', monospace; }
        @keyframes blink { 0%,49% {opacity:1} 50%,100% {opacity:0} }
        .cursor-blink { animation: blink 1s step-end infinite; }
      `}</style>

      <div className="mx-auto grid max-w-[1400px] grid-cols-1 gap-5 lg:grid-cols-[220px_1fr]">
        <GlassPanel className="h-fit p-4 lg:sticky lg:top-6">
          <div className="mb-6 flex items-center gap-2 px-1">
            <ShieldCheck size={20} className="text-amber-400" strokeWidth={2.2} />
            <span className="display text-lg font-semibold tracking-tight">VIGIL</span>
          </div>

          <div className="space-y-1">
            <NavItem icon={LayoutDashboard} label="Tableau de bord" active />
            <NavItem icon={BarChart3} label="Anomalies de logs" />
            <NavItem icon={Sparkles} label="Analyse multi-LLM" />
            <NavItem icon={ListChecks} label="Simulateur d'attaque" />
            <NavItem icon={FolderKanban} label="Mitigations" />
            <NavItem icon={CalendarDays} label="Historique" />
          </div>

          <div className="mt-6 border-t border-neutral-800 pt-4">
            <p className="mb-2 px-3 text-[10px] uppercase tracking-widest text-neutral-600">Intégrations</p>
            <NavItem icon={Slack} label="Slack" />
            <NavItem icon={Sparkles} label="Claude + GPT-4" />
          </div>

          <div className="mt-6 border-t border-neutral-800 pt-4">
            <p className="mb-2 px-3 text-[10px] uppercase tracking-widest text-neutral-600">Équipe</p>
            <div className="flex items-center gap-2 px-3 py-1.5 text-sm text-neutral-400">
              <span className="h-2 w-2 rounded-full bg-cyan-400" /> SecOps
            </div>
            <div className="flex items-center gap-2 px-3 py-1.5 text-sm text-neutral-400">
              <span className="h-2 w-2 rounded-full bg-amber-400" /> Réponse à incident
            </div>
          </div>

          <div className="mt-6">
            <NavItem icon={Settings} label="Paramètres" />
          </div>
        </GlassPanel>

        <div className="space-y-5">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="display text-2xl font-semibold">Bonsoir, {email.split('@')[0] || 'Dilan'}</h1>
              <p className="mt-0.5 text-sm text-neutral-500">{openAlerts.length} mitigations attendent votre validation</p>
            </div>
            <div className="flex items-center gap-3">
              <button onClick={handleRunSimulation} className="hidden items-center gap-2 rounded-full bg-neutral-100 px-4 py-2 text-sm font-medium text-neutral-900 transition hover:bg-white sm:flex">
                <Plus size={15} /> Nouvelle simulation
              </button>
              <button className="flex h-9 w-9 items-center justify-center rounded-full border border-neutral-800 text-neutral-400 hover:text-neutral-100">
                <Search size={16} />
              </button>
              <button className="relative flex h-9 w-9 items-center justify-center rounded-full border border-neutral-800 text-neutral-400 hover:text-neutral-100">
                <Bell size={16} />
                <span className="absolute -right-1 -top-1 flex h-4 w-4 items-center justify-center rounded-full bg-amber-400 text-[9px] font-bold text-neutral-950">{openAlerts.length}</span>
              </button>
              <div className="h-9 w-9 rounded-full border border-neutral-700 bg-gradient-to-br from-neutral-600 to-neutral-800" />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
            <GlassPanel className="bg-neutral-900/80 p-5">
              <div className="mb-4 flex items-center justify-between">
                <h3 className="text-sm font-medium text-neutral-200">Vue d'ensemble</h3>
                <MoreVertical size={16} className="text-neutral-600" />
              </div>
              <div className="mb-5 flex items-end gap-6">
                <div>
                  <p className="display text-3xl font-semibold">{alerts.length}</p>
                  <p className="mt-1 text-[11px] leading-tight text-neutral-500">alertes<br />triées (total)</p>
                </div>
                <div>
                  <p className="display text-3xl font-semibold text-amber-400">{totalLogEvents}</p>
                  <p className="mt-1 text-[11px] leading-tight text-neutral-500">logs<br />ingérés</p>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2">
                {[
                  [String(alerts.filter((item) => item.status === 'OPEN').length), 'Ouvertes'],
                  [String(criticalCount), 'Critiques'],
                  [String(totalLogEvents), 'Sources'],
                ].map(([n, l]) => (
                  <div key={l} className="rounded-xl border border-neutral-800 bg-neutral-950/60 py-3 text-center">
                    <p className="mono text-sm font-medium">{n}</p>
                    <p className="mt-1 text-[10px] text-neutral-500">{l}</p>
                  </div>
                ))}
              </div>
            </GlassPanel>

            <GlassPanel className="p-5">
              <div className="mb-1 flex items-center justify-between">
                <h3 className="text-sm font-medium text-neutral-200">Analyse hebdo · multi-LLM</h3>
                <ArrowUpRight size={15} className="text-neutral-600" />
              </div>
              <div className="mb-2 flex items-center gap-4">
                <span className="flex items-center gap-1.5 text-[11px] text-neutral-500"><span className="h-2 w-2 rounded-full bg-cyan-400" />Claude</span>
                <span className="flex items-center gap-1.5 text-[11px] text-neutral-500"><span className="h-2 w-2 rounded-full bg-amber-400" />GPT-4</span>
                <span className="ml-auto text-[11px] font-medium text-cyan-400">+18% confiance</span>
              </div>
              <div className="h-[110px]">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={weekly} margin={{ top: 5, right: 5, left: 5, bottom: 0 }}>
                    <XAxis dataKey="day" tick={{ fill: '#525252', fontSize: 10 }} axisLine={false} tickLine={false} />
                    <Tooltip contentStyle={{ background: '#171717', border: '1px solid #262626', borderRadius: 8, fontSize: 11 }} labelStyle={{ color: '#a3a3a3' }} />
                    <Line type="monotone" dataKey="claude" stroke="#22d3ee" strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="gpt4" stroke="#fbbf24" strokeWidth={2} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </GlassPanel>

            <GlassPanel className="flex flex-col items-center p-5">
              <div className="mb-2 flex w-full items-center justify-between">
                <div>
                  <h3 className="text-sm font-medium text-neutral-200">Progression du mois</h3>
                  <p className="mt-0.5 text-[11px] font-medium text-amber-400">+20% vs mois dernier</p>
                </div>
              </div>
              <div className="my-1 h-32 w-32">
                <ApprovalGauge pct={shouldShowApprovalGauge} />
              </div>
              <div className="mb-3 flex items-center gap-3 text-[11px] text-neutral-500">
                <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-neutral-600" />Détectées</span>
                <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-cyan-400" />Analysées</span>
                <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-amber-400" />Mitigées</span>
              </div>
              <div className="flex w-full items-center gap-2">
                <button onClick={handleIngestSample} className="flex h-8 w-8 items-center justify-center rounded-full border border-neutral-800 text-neutral-400"><Share2 size={13} /></button>
                <button onClick={handleRunSimulation} className="flex flex-1 items-center justify-center gap-2 rounded-full border border-neutral-800 py-2 text-xs font-medium text-neutral-300 transition hover:bg-neutral-800/60">
                  Exporter le rapport <Download size={13} />
                </button>
              </div>
            </GlassPanel>
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-[1fr_1.4fr]">
            <GlassPanel className="p-5">
              <div className="mb-4 flex items-center justify-between">
                <h3 className="text-sm font-medium text-neutral-200">Checklist de réponse</h3>
                <span className="mono text-[11px] text-neutral-500">{items.filter((item) => item.done).length}/{items.length}</span>
              </div>
              <div className="space-y-3">
                {items.map((it) => (
                  <div key={it.id} className="flex cursor-pointer items-center gap-3" onClick={() => setItems((prev) => prev.map((item) => (item.id === it.id ? { ...item, done: !item.done } : item)))}>
                    {it.done ? (
                      <CheckCircle2 size={17} className="shrink-0 text-cyan-400" />
                    ) : (
                      <Circle size={17} className="shrink-0 text-neutral-700" />
                    )}
                    <span className={`text-sm ${it.done ? 'text-neutral-500 line-through' : 'text-neutral-200'}`}>{it.label}</span>
                  </div>
                ))}
              </div>
            </GlassPanel>

            <GlassPanel className="relative p-5">
              <div className="mb-4 flex items-center justify-between">
                <h3 className="text-sm font-medium text-neutral-200">En attente de validation ({openAlerts.length})</h3>
                <span className="flex cursor-pointer items-center gap-1 text-[11px] text-neutral-500 hover:text-neutral-300">Voir tout <ChevronDown size={12} className="-rotate-90" /></span>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                {openAlerts.length > 0 ? openAlerts.slice(0, 3).map((alert) => (
                  <div key={alert.id} className="relative rounded-xl border border-neutral-800 bg-neutral-950/60 p-4">
                    <div className="mb-3 flex items-center justify-between">
                      <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-amber-400/15">
                        <ShieldAlert size={15} className="text-amber-400" />
                      </div>
                      <button onClick={() => setMenuOpenId((current) => current === alert.id ? null : alert.id)} className="text-neutral-600 hover:text-neutral-300">
                        <MoreVertical size={15} />
                      </button>
                    </div>
                    <p className="text-sm font-medium leading-snug">{alert.title}</p>
                    <p className="mt-1 text-[11px] leading-snug text-neutral-500">{alert.summary}</p>
                    <div className="mt-4 flex items-center justify-between">
                      <span className="text-[10px] text-neutral-600">{new Date(alert.createdAt).toLocaleDateString('fr-FR')}</span>
                      <Bell size={13} className="text-neutral-600" />
                    </div>

                    {menuOpenId === alert.id && (
                      <div className="absolute right-3 top-10 z-10 w-32 overflow-hidden rounded-lg border border-neutral-800 bg-neutral-900 shadow-xl">
                                        {[
                          { label: 'Approuver', icon: CheckCircle2 },
                          { label: 'Modifier', icon: Pencil },
                          { label: 'Rejeter', icon: Trash2 },
                        ].map((action) => {
                          const Icon = action.icon;
                          return (
                            <button
                              key={action.label}
                              onClick={() => handleMitigationAction(action.label === 'Approuver' ? 'approve' : action.label === 'Modifier' ? 'modify' : 'reject', alert)}
                              className="flex w-full items-center gap-2 px-3 py-2 text-[11px] text-neutral-300 transition hover:bg-neutral-800"
                            >
                              <Icon size={12} />
                              {action.label}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )) : (
                  <div className="rounded-xl border border-dashed border-neutral-800 p-4 text-sm text-neutral-500 sm:col-span-3">
                    Aucune alerte ouverte n’attend une action. Les nouvelles détections apparaîtront ici.
                  </div>
                )}

                <div className="flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-neutral-800 py-6 text-neutral-600 transition hover:border-neutral-700 hover:text-neutral-300">
                  <Plus size={16} />
                  <span className="text-[11px]">Nouvelle mitigation</span>
                </div>
              </div>
            </GlassPanel>
          </div>

          <GlassPanel className="overflow-hidden p-0">
            <div className="flex items-center justify-between border-b border-neutral-800 px-5 py-3">
              <div className="flex items-center gap-2">
                <span className="relative flex h-2 w-2">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-red-400 opacity-75" />
                  <span className="relative inline-flex h-2 w-2 rounded-full bg-red-400" />
                </span>
                <h3 className="text-sm font-medium text-neutral-200">Flux d'anomalies en direct</h3>
              </div>
              <span className="mono text-[10px] text-neutral-600">stream: prod-cluster-01</span>
            </div>
            <div ref={feedRef} className="mono h-[168px] overflow-y-auto bg-neutral-950/70 px-5 py-4 text-[12px] leading-relaxed">
              {feed.map((l, i) => (
                <div key={`${l.txt}-${i}`} className="flex gap-3 text-neutral-500">
                  <span className="shrink-0 text-neutral-700">{new Date(Date.now() - (feed.length - i) * 3000).toLocaleTimeString('fr-FR', { hour12: false })}</span>
                  <span className={`${levelColor[l.lvl]} w-10 shrink-0`}>{l.lvl}</span>
                  <span className="text-neutral-400">{l.txt}</span>
                </div>
              ))}
              <span className="cursor-blink text-cyan-400">▍</span>
            </div>
          </GlassPanel>

          <div>
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-medium text-neutral-200">Simulations récentes</h3>
              <div className="flex items-center gap-3">
                <span className="flex items-center gap-1 text-[11px] text-neutral-500">Trier par <ChevronDown size={12} /></span>
                <LayoutGrid size={15} className="text-neutral-200" />
                <List size={15} className="text-neutral-600" />
              </div>
            </div>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              {simulations.map((s) => (
                <div key={s.id} className="rounded-2xl border border-neutral-800 bg-neutral-900 p-4">
                  <div className="mb-6 flex items-start justify-between">
                    <p className="pr-2 text-sm font-medium leading-snug">{s.name}</p>
                    <div className="h-8 w-8 shrink-0 rounded-full border-2 border-neutral-700 flex items-center justify-center" style={{ borderTopColor: s.pct === 100 ? '#22d3ee' : '#fbbf24' }}>
                      <span className="mono text-[9px]">{s.pct}%</span>
                    </div>
                  </div>
                  <div className="mb-1 flex items-center gap-1.5">
                    <span className={`h-1.5 w-1.5 rounded-full ${s.status === 'Terminée' ? 'bg-cyan-400' : 'bg-amber-400'}`} />
                    <span className="text-[11px] text-neutral-400">{s.status}</span>
                  </div>
                  <p className="text-[11px] leading-snug text-neutral-600">{s.meta}</p>
                </div>
              ))}
            </div>
          </div>

          <GlassPanel className="p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm text-neutral-400">{statusMessage || 'Le tableau de bord est connecté au backend ESC.'}</p>
              <div className="flex items-center gap-2">
                <button onClick={handleIngestSample} className="rounded-full border border-neutral-800 px-3 py-1.5 text-sm text-neutral-300 transition hover:bg-neutral-800/60">Ingest logs</button>
                <button onClick={() => void loadDashboardData()} className="rounded-full border border-neutral-800 px-3 py-1.5 text-sm text-neutral-300 transition hover:bg-neutral-800/60">Rafraîchir</button>
                <button onClick={handleLogout} className="rounded-full border border-neutral-800 px-3 py-1.5 text-sm text-neutral-300 transition hover:bg-neutral-800/60">Déconnexion</button>
              </div>
            </div>
          </GlassPanel>
        </div>
      </div>
    </div>
  );
}

