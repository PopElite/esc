// ESC - Shared Types

export interface ESCRequest extends Request {
  user?: {
    id: string;
    email: string;
    role: string;
    organizationId: string;
  };
  requestId?: string;
  startTime?: number;
}

export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
    details?: unknown;
  };
  meta?: {
    requestId: string;
    timestamp: string;
    duration?: number;
  };
}

export type RiskLevel = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type AlertStatus = 'OPEN' | 'ACKNOWLEDGED' | 'IN_PROGRESS' | 'RESOLVED' | 'FALSE_POSITIVE' | 'SUPPRESSED';
export type DetectionMethod = 'RULE_BASED' | 'STATISTICAL' | 'ML_MODEL' | 'LLM_ANALYSIS' | 'SIGNATURE' | 'HEURISTIC';

export interface NormalizedLogEvent {
  timestamp: Date;
  ipAddress?: string;
  userId?: string;
  endpoint?: string;
  method?: string;
  statusCode?: number;
  userAgent?: string;
  country?: string;
  bytes?: number;
  duration?: number;
  [key: string]: unknown;
}

export interface DetectionResult {
  detected: boolean;
  category?: string;
  riskLevel?: RiskLevel;
  confidence: number;
  evidence: Record<string, unknown>;
  method: DetectionMethod;
}

export interface LLMAnalysis {
  model: string;
  provider: string;
  riskLevel: RiskLevel;
  summary: string;
  threatIndicators: string[];
  mitigationRecommendations: Array<string | {
    title?: string;
    description?: string;
    requiresApproval?: boolean;
    priority?: string;
  }>;
  confidence: number;
  analysisTime: number;
  attackPhase?: string | null;
  mitreAttackId?: string | null;
  falsePositiveLikelihood?: string;
}

export interface MitigationAction {
  id: string;
  title: string;
  description: string;
  severity: RiskLevel;
  automated: false; // NEVER true - no destructive auto-execution
  steps: string[];
  estimatedTime: string;
  requiresApproval: boolean;
  approvalRoles: string[];
}

export interface QueueJob<T = unknown> {
  id: string;
  type: string;
  payload: T;
  priority: number;
  attempts: number;
  maxAttempts: number;
  createdAt: Date;
}
