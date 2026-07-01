import React, { useState, useEffect, useRef } from "react";
import {
  LineChart, Line, XAxis, ResponsiveContainer, Tooltip,
} from "recharts";
import {
  ShieldCheck, Search, Bell, Plus, Share2, Download, MoreVertical,
  CheckCircle2, Circle, Pencil, Trash2, Pin, ChevronDown, LayoutGrid,
  List, LayoutDashboard, CalendarDays, ListChecks, BarChart3, FolderKanban,
  Slack, Sparkles, Settings, ShieldAlert, KeyRound, X, ArrowUpRight,
} from "lucide-react";

/* ---------------------------------- data ---------------------------------- */

const weekly = [
  { day: "M", claude: 32, gpt4: 28 },
  { day: "T", claude: 45, gpt4: 40 },
  { day: "W", claude: 38, gpt4: 52 },
  { day: "T", claude: 60, gpt4: 48 },
  { day: "F", claude: 55, gpt4: 62 },
  { day: "S", claude: 78, gpt4: 70 },
  { day: "S", claude: 42, gpt4: 45 },
];

const checklist = [
  { id: 1, label: "Examiner 2 sessions signalées", done: true },
  { id: 2, label: "Lancer le balayage sandbox quotidien", done: false },
  { id: 3, label: "Clôturer l'investigation phishing INC-2291", done: false },
  { id: 4, label: "Faire tourner les clés API compromises", done: false },
];

const simulations = [
  { id: 1, name: "Credential Stuffing Sim", status: "En cours", pct: 65, meta: "Cible : auth-service · démarré il y a 3h" },
  { id: 2, name: "Prompt Injection Sweep", status: "Terminée", pct: 100, meta: "Cible : llm-gateway · 12 vecteurs testés" },
  { id: 3, name: "Ransomware Detonation", status: "En cours", pct: 40, meta: "Sandbox isolé · aucune propagation" },
];

const logLines = [
  { lvl: "INFO", txt: "auth-service — connexion réussie uid:8841 depuis 10.4.2.19" },
  { lvl: "WARN", txt: "gateway-llm — pic de tokens sortants (+340%) sur session sk_prod_7a2" },
  { lvl: "CRIT", txt: "wks-114 — mouvement latéral détecté vers db-primary, hash 9f2a1c" },
  { lvl: "INFO", txt: "sandbox-3 — détonation malware.exe terminée, aucun C2 observé" },
  { lvl: "WARN", txt: "modèle Claude — score d'anomalie 0.87 sur requête prompt-injection" },
  { lvl: "INFO", txt: "mitigation — clé AWS AKIA••••91F rotée avec succès" },
];

const levelColor = { INFO: "text-cyan-400", WARN: "text-amber-400", CRIT: "text-red-400" };

/* --------------------------------- helpers --------------------------------- */

function GlassPanel({ className = "", children }) {
  return (
    <div
      className={`rounded-2xl border border-neutral-800 bg-neutral-900/60 backdrop-blur-xl shadow-[0_0_0_1px_rgba(255,255,255,0.02)] ${className}`}
    >
      {children}
    </div>
  );
}

function NavItem({ icon: Icon, label, active }) {
  return (
    <div
      className={`flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm cursor-pointer transition-colors ${
        active
          ? "bg-neutral-100 text-neutral-900 font-medium"
          : "text-neutral-400 hover:text-neutral-100 hover:bg-neutral-800/60"
      }`}
    >
      <Icon size={16} strokeWidth={2} />
      <span>{label}</span>
    </div>
  );
}

/* ---------------------------------- gauge ---------------------------------- */

function ApprovalGauge({ pct = 82 }) {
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
        style={{ transition: "stroke-dashoffset 1s ease" }}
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

/* --------------------------------- component -------------------------------- */

export default function VigilDashboard() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [items, setItems] = useState(checklist);
  const [feed, setFeed] = useState(logLines.slice(0, 4));
  const feedRef = useRef(null);
  const idx = useRef(4);

  useEffect(() => {
    const t = setInterval(() => {
      setFeed((prev) => {
        const next = [...prev, logLines[idx.current % logLines.length]];
        idx.current += 1;
        return next.slice(-6);
      });
    }, 3200);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (feedRef.current) feedRef.current.scrollTop = feedRef.current.scrollHeight;
  }, [feed]);

  const toggle = (id) =>
    setItems((prev) => prev.map((i) => (i.id === id ? { ...i, done: !i.done } : i)));

  return (
    <div
      className="min-h-screen w-full bg-neutral-950 text-neutral-100 p-4 md:p-6"
      style={{ fontFamily: "Inter, ui-sans-serif, system-ui" }}
    >
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
        .display { font-family: 'Space Grotesk', sans-serif; }
        .mono { font-family: 'JetBrains Mono', monospace; }
        @keyframes blink { 0%,49% {opacity:1} 50%,100% {opacity:0} }
        .cursor-blink { animation: blink 1s step-end infinite; }
      `}</style>

      <div className="max-w-[1400px] mx-auto grid grid-cols-1 lg:grid-cols-[220px_1fr] gap-5">
        {/* ---------------- sidebar ---------------- */}
        <GlassPanel className="p-4 h-fit lg:sticky lg:top-6">
          <div className="flex items-center gap-2 px-1 mb-6">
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

          <div className="mt-6 pt-4 border-t border-neutral-800">
            <p className="text-[10px] uppercase tracking-widest text-neutral-600 px-3 mb-2">Intégrations</p>
            <NavItem icon={Slack} label="Slack" />
            <NavItem icon={Sparkles} label="Claude + GPT-4" />
          </div>

          <div className="mt-6 pt-4 border-t border-neutral-800">
            <p className="text-[10px] uppercase tracking-widest text-neutral-600 px-3 mb-2">Équipe</p>
            <div className="flex items-center gap-2 px-3 py-1.5 text-sm text-neutral-400">
              <span className="w-2 h-2 rounded-full bg-cyan-400" /> SecOps
            </div>
            <div className="flex items-center gap-2 px-3 py-1.5 text-sm text-neutral-400">
              <span className="w-2 h-2 rounded-full bg-amber-400" /> Réponse à incident
            </div>
          </div>

          <div className="mt-6">
            <NavItem icon={Settings} label="Paramètres" />
          </div>
        </GlassPanel>

        {/* ---------------- main ---------------- */}
        <div className="space-y-5">
          {/* top bar */}
          <div className="flex items-center justify-between">
            <div>
              <h1 className="display text-2xl font-semibold">Bonsoir, Dilan</h1>
              <p className="text-sm text-neutral-500 mt-0.5">3 mitigations attendent votre validation</p>
            </div>
            <div className="flex items-center gap-3">
              <button className="hidden sm:flex items-center gap-2 bg-neutral-100 text-neutral-900 text-sm font-medium px-4 py-2 rounded-full hover:bg-white transition-colors">
                <Plus size={15} /> Nouvelle simulation
              </button>
              <button className="w-9 h-9 rounded-full border border-neutral-800 flex items-center justify-center text-neutral-400 hover:text-neutral-100">
                <Search size={16} />
              </button>
              <button className="w-9 h-9 rounded-full border border-neutral-800 flex items-center justify-center text-neutral-400 hover:text-neutral-100 relative">
                <Bell size={16} />
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-amber-400 text-[9px] font-bold text-neutral-950 flex items-center justify-center">3</span>
              </button>
              <div className="w-9 h-9 rounded-full bg-gradient-to-br from-neutral-600 to-neutral-800 border border-neutral-700" />
            </div>
          </div>

          {/* row 1: overview / weekly / gauge */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            <GlassPanel className="p-5 bg-neutral-900/80">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-medium text-sm text-neutral-200">Vue d'ensemble</h3>
                <MoreVertical size={16} className="text-neutral-600" />
              </div>
              <div className="flex items-end gap-6 mb-5">
                <div>
                  <p className="text-3xl font-semibold display">128</p>
                  <p className="text-[11px] text-neutral-500 leading-tight mt-1">anomalies<br />triées (total)</p>
                </div>
                <div>
                  <p className="text-3xl font-semibold display text-amber-400">6</p>
                  <p className="text-[11px] text-neutral-500 leading-tight mt-1">sandboxes<br />actifs</p>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2">
                {[["28", "Sources"], ["14", "En revue"], ["11", "Mitigées"]].map(([n, l]) => (
                  <div key={l} className="rounded-xl border border-neutral-800 bg-neutral-950/60 py-3 text-center">
                    <p className="mono text-sm font-medium">{n}</p>
                    <p className="text-[10px] text-neutral-500 mt-1">{l}</p>
                  </div>
                ))}
              </div>
            </GlassPanel>

            <GlassPanel className="p-5">
              <div className="flex items-center justify-between mb-1">
                <h3 className="font-medium text-sm text-neutral-200">Analyse hebdo · multi-LLM</h3>
                <ArrowUpRight size={15} className="text-neutral-600" />
              </div>
              <div className="flex items-center gap-4 mb-2">
                <span className="flex items-center gap-1.5 text-[11px] text-neutral-500"><span className="w-2 h-2 rounded-full bg-cyan-400" />Claude</span>
                <span className="flex items-center gap-1.5 text-[11px] text-neutral-500"><span className="w-2 h-2 rounded-full bg-amber-400" />GPT-4</span>
                <span className="ml-auto text-[11px] font-medium text-cyan-400">+18% confiance</span>
              </div>
              <div className="h-[110px]">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={weekly} margin={{ top: 5, right: 5, left: 5, bottom: 0 }}>
                    <XAxis dataKey="day" tick={{ fill: "#525252", fontSize: 10 }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{ background: "#171717", border: "1px solid #262626", borderRadius: 8, fontSize: 11 }}
                      labelStyle={{ color: "#a3a3a3" }}
                    />
                    <Line type="monotone" dataKey="claude" stroke="#22d3ee" strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="gpt4" stroke="#fbbf24" strokeWidth={2} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </GlassPanel>

            <GlassPanel className="p-5 flex flex-col items-center">
              <div className="w-full flex items-center justify-between mb-2">
                <div>
                  <h3 className="font-medium text-sm text-neutral-200">Progression du mois</h3>
                  <p className="text-[11px] text-amber-400 font-medium mt-0.5">+20% vs mois dernier</p>
                </div>
              </div>
              <div className="w-32 h-32 my-1">
                <ApprovalGauge pct={82} />
              </div>
              <div className="flex items-center gap-3 text-[11px] text-neutral-500 mb-3">
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-neutral-600" />Détectées</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-cyan-400" />Analysées</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-amber-400" />Mitigées</span>
              </div>
              <div className="w-full flex items-center gap-2">
                <button className="w-8 h-8 rounded-full border border-neutral-800 flex items-center justify-center text-neutral-400"><Share2 size={13} /></button>
                <button className="flex-1 flex items-center justify-center gap-2 text-xs font-medium border border-neutral-800 rounded-full py-2 text-neutral-300 hover:bg-neutral-800/60">
                  Exporter le rapport <Download size={13} />
                </button>
              </div>
            </GlassPanel>
          </div>

          {/* row 2: checklist / pending approvals */}
          <div className="grid grid-cols-1 lg:grid-cols-[1fr_1.4fr] gap-5">
            <GlassPanel className="p-5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-medium text-sm text-neutral-200">Checklist de réponse</h3>
                <span className="text-[11px] text-neutral-500 mono">1/4</span>
              </div>
              <div className="space-y-3">
                {items.map((it) => (
                  <div key={it.id} className="flex items-center gap-3 cursor-pointer" onClick={() => toggle(it.id)}>
                    {it.done ? (
                      <CheckCircle2 size={17} className="text-cyan-400 shrink-0" />
                    ) : (
                      <Circle size={17} className="text-neutral-700 shrink-0" />
                    )}
                    <span className={`text-sm ${it.done ? "text-neutral-500 line-through" : "text-neutral-200"}`}>{it.label}</span>
                  </div>
                ))}
              </div>
            </GlassPanel>

            <GlassPanel className="p-5 relative">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-medium text-sm text-neutral-200">En attente de validation (2)</h3>
                <span className="text-[11px] text-neutral-500 flex items-center gap-1 cursor-pointer hover:text-neutral-300">Voir tout <ChevronDown size={12} className="-rotate-90" /></span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="rounded-xl border border-neutral-800 bg-neutral-950/60 p-4 relative">
                  <div className="flex items-center justify-between mb-3">
                    <div className="w-8 h-8 rounded-lg bg-amber-400/15 flex items-center justify-center">
                      <ShieldAlert size={15} className="text-amber-400" />
                    </div>
                    <button onClick={() => setMenuOpen((v) => !v)} className="text-neutral-600 hover:text-neutral-300">
                      <MoreVertical size={15} />
                    </button>
                  </div>
                  <p className="text-sm font-medium leading-snug">Isoler l'hôte WKS-114</p>
                  <p className="text-[11px] text-neutral-500 mt-1 leading-snug">Consensus Claude + GPT-4 : mouvement latéral</p>
                  <div className="flex items-center justify-between mt-4">
                    <span className="text-[10px] text-neutral-600">Aujourd'hui</span>
                    <Bell size={13} className="text-neutral-600" />
                  </div>

                  {menuOpen && (
                    <div className="absolute top-10 right-3 w-32 rounded-lg border border-neutral-800 bg-neutral-900 shadow-xl z-10 overflow-hidden">
                      {[["Approuver", CheckCircle2], ["Modifier", Pencil], ["Rejeter", Trash2]].map(([l, I]) => (
                        <div key={l} className="flex items-center gap-2 px-3 py-2 text-[11px] text-neutral-300 hover:bg-neutral-800 cursor-pointer">
                          <I size={12} /> {l}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-neutral-800 bg-neutral-950/60 p-4">
                  <div className="flex items-center justify-between mb-3">
                    <div className="w-8 h-8 rounded-lg bg-cyan-400/15 flex items-center justify-center">
                      <KeyRound size={15} className="text-cyan-400" />
                    </div>
                  </div>
                  <p className="text-sm font-medium leading-snug">Rotation des clés AWS</p>
                  <p className="text-[11px] text-neutral-500 mt-1 leading-snug">Fenêtre de maintenance planifiée</p>
                  <div className="flex items-center justify-between mt-4">
                    <span className="text-[10px] text-neutral-600 mono">02.09.2026</span>
                    <Bell size={13} className="text-neutral-600" />
                  </div>
                </div>

                <div className="rounded-xl border border-dashed border-neutral-800 flex flex-col items-center justify-center gap-2 py-6 text-neutral-600 hover:text-neutral-300 hover:border-neutral-700 cursor-pointer transition-colors">
                  <Plus size={16} />
                  <span className="text-[11px]">Nouvelle mitigation</span>
                </div>
              </div>
            </GlassPanel>
          </div>

          {/* row 3: live log anomaly feed — signature element */}
          <GlassPanel className="p-0 overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3 border-b border-neutral-800">
              <div className="flex items-center gap-2">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-red-400" />
                </span>
                <h3 className="font-medium text-sm text-neutral-200">Flux d'anomalies en direct</h3>
              </div>
              <span className="text-[10px] mono text-neutral-600">stream: prod-cluster-01</span>
            </div>
            <div ref={feedRef} className="mono text-[12px] leading-relaxed px-5 py-4 h-[168px] overflow-y-auto bg-neutral-950/70">
              {feed.map((l, i) => (
                <div key={i} className="flex gap-3 text-neutral-500">
                  <span className="text-neutral-700 shrink-0">{new Date(Date.now() - (feed.length - i) * 3000).toLocaleTimeString("fr-FR", { hour12: false })}</span>
                  <span className={`${levelColor[l.lvl]} shrink-0 w-10`}>{l.lvl}</span>
                  <span className="text-neutral-400">{l.txt}</span>
                </div>
              ))}
              <span className="text-cyan-400 cursor-blink">▍</span>
            </div>
          </GlassPanel>

          {/* row 4: recent simulations */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="font-medium text-sm text-neutral-200">Simulations récentes</h3>
              <div className="flex items-center gap-3">
                <span className="text-[11px] text-neutral-500 flex items-center gap-1">Trier par <ChevronDown size={12} /></span>
                <LayoutGrid size={15} className="text-neutral-200" />
                <List size={15} className="text-neutral-600" />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              {simulations.map((s) => (
                <div key={s.id} className="rounded-2xl bg-neutral-900 border border-neutral-800 p-4">
                  <div className="flex items-start justify-between mb-6">
                    <p className="text-sm font-medium leading-snug pr-2">{s.name}</p>
                    <div className="w-8 h-8 rounded-full border-2 border-neutral-700 flex items-center justify-center shrink-0" style={{ borderTopColor: s.pct === 100 ? "#22d3ee" : "#fbbf24" }}>
                      <span className="text-[9px] mono">{s.pct}%</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 mb-1">
                    <span className={`w-1.5 h-1.5 rounded-full ${s.status === "Terminée" ? "bg-cyan-400" : "bg-amber-400"}`} />
                    <span className="text-[11px] text-neutral-400">{s.status}</span>
                  </div>
                  <p className="text-[11px] text-neutral-600 leading-snug">{s.meta}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
