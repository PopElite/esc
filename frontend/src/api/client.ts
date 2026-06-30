import axios from 'axios';

const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:3001/api/v1';

export const api = axios.create({ baseURL: API_BASE });

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('esc_access_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

export interface LoginResponse {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  user: { id: string; email: string; role: string; organizationId: string };
}

export async function login(email: string, password: string): Promise<LoginResponse> {
  const res = await api.post('/auth/login', { email, password });
  return res.data.data;
}

export interface Alert {
  id: string;
  title: string;
  summary: string;
  riskLevel: string;
  status: string;
  createdAt: string;
  detection?: {
    category: string;
    confidence: number;
    method: string;
    llmModel?: string;
    logEvent?: { ipAddress?: string; endpoint?: string; timestamp: string };
  };
}

export async function fetchAlerts(params?: { status?: string; riskLevel?: string }): Promise<{ alerts: Alert[]; total: number }> {
  const res = await api.get('/alerts', { params });
  return res.data.data;
}

export async function acknowledgeAlert(id: string): Promise<Alert> {
  const res = await api.post(`/alerts/${id}/acknowledge`);
  return res.data.data;
}

export async function fetchDashboardStats(): Promise<Record<string, unknown>> {
  const res = await api.get('/dashboard/stats');
  return res.data.data;
}

export interface IngestEvent {
  timestamp: string;
  rawPayload: Record<string, unknown>;
  ipAddress?: string;
  endpoint?: string;
  method?: string;
  statusCode?: number;
  userAgent?: string;
}

export async function ingestLogs(sourceId: string, events: IngestEvent[], analyzeWithLLM = true) {
  const res = await api.post('/logs/ingest', { sourceId, events, analyzeWithLLM });
  return res.data.data;
}
