import crypto from 'crypto';
import { NormalizedLogEvent, DetectionResult, RiskLevel, DetectionMethod } from '../../shared/types';
import { logger } from '../../shared/utils/logger';

// ─── Built-in Detection Rules ─────────────────────────────────────────────────

interface Rule {
  id: string;
  name: string;
  category: string;
  riskLevel: RiskLevel;
  check: (event: NormalizedLogEvent, context: DetectionContext) => DetectionResult;
}

interface DetectionContext {
  recentEvents: NormalizedLogEvent[];
  ipHistory: Map<string, number[]>;      // IP -> [timestamps]
  userHistory: Map<string, number[]>;   // User -> [timestamps]
  endpointStats: Map<string, number>;   // Endpoint -> hit count (1h window)
}

// ─── Brute Force Detection ────────────────────────────────────────────────────

const BRUTE_FORCE_THRESHOLD = 10;
const BRUTE_FORCE_WINDOW_MS = 5 * 60 * 1000; // 5 minutes

const bruteForceRule: Rule = {
  id: 'BF-001',
  name: 'Brute Force Login Detection',
  category: 'BRUTE_FORCE',
  riskLevel: 'HIGH',
  check: (event, ctx) => {
    if (!event.ipAddress || event.statusCode !== 401) {
      return { detected: false, confidence: 0, evidence: {}, method: 'RULE_BASED' };
    }

    const now = event.timestamp.getTime();
    const history = ctx.ipHistory.get(event.ipAddress) || [];
    const recent = history.filter(t => now - t < BRUTE_FORCE_WINDOW_MS);

    if (recent.length >= BRUTE_FORCE_THRESHOLD) {
      return {
        detected: true,
        category: 'BRUTE_FORCE',
        riskLevel: recent.length > 50 ? 'CRITICAL' : 'HIGH',
        confidence: Math.min(0.99, 0.5 + (recent.length / 100)),
        evidence: {
          ip: event.ipAddress,
          failedAttempts: recent.length,
          windowMinutes: 5,
          firstSeen: new Date(Math.min(...recent)).toISOString(),
          lastSeen: event.timestamp.toISOString(),
        },
        method: 'RULE_BASED',
      };
    }

    return { detected: false, confidence: 0, evidence: {}, method: 'RULE_BASED' };
  },
};

// ─── SQL Injection Detection ──────────────────────────────────────────────────

const SQL_INJECTION_PATTERNS = [
  /(\b(UNION|SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE)\b.*\b(FROM|INTO|WHERE|TABLE)\b)/i,
  /('|"|;|--|\/\*|\*\/|xp_|sp_)/,
  /(\b(OR|AND)\b\s+\d+\s*=\s*\d+)/i,
  /(SLEEP\s*\(\s*\d+\s*\)|WAITFOR\s+DELAY)/i,
  /(BENCHMARK\s*\(|LOAD_FILE\s*\()/i,
  /(\bCAST\s*\(|\bCONVERT\s*\(.*\bCHAR\b)/i,
];

const sqlInjectionRule: Rule = {
  id: 'INJ-001',
  name: 'SQL Injection Detection',
  category: 'SQL_INJECTION',
  riskLevel: 'CRITICAL',
  check: (event) => {
    const targets = [
      event.endpoint,
      JSON.stringify(event.queryParams || {}),
      JSON.stringify(event.body || {}),
    ].filter(Boolean).join(' ');

    if (!targets) return { detected: false, confidence: 0, evidence: {}, method: 'SIGNATURE' };

    const matchedPatterns: string[] = [];
    for (const pattern of SQL_INJECTION_PATTERNS) {
      if (pattern.test(targets)) {
        matchedPatterns.push(pattern.toString());
      }
    }

    if (matchedPatterns.length > 0) {
      return {
        detected: true,
        category: 'SQL_INJECTION',
        riskLevel: 'CRITICAL',
        confidence: Math.min(0.95, 0.6 + matchedPatterns.length * 0.1),
        evidence: {
          matchedPatterns: matchedPatterns.length,
          endpoint: event.endpoint,
          ip: event.ipAddress,
          method: event.method,
        },
        method: 'SIGNATURE',
      };
    }

    return { detected: false, confidence: 0, evidence: {}, method: 'SIGNATURE' };
  },
};

// ─── Path Traversal Detection ─────────────────────────────────────────────────

const PATH_TRAVERSAL_PATTERNS = [
  /\.\.[\/\\]/,
  /%2e%2e[%2f%5c]/i,
  /\.\.%2f/i,
  /%252e%252e/i,
  /\/etc\/passwd/i,
  /\/etc\/shadow/i,
  /\/proc\/self/i,
  /c:\\windows\\system32/i,
];

const pathTraversalRule: Rule = {
  id: 'PT-001',
  name: 'Path Traversal Detection',
  category: 'PATH_TRAVERSAL',
  riskLevel: 'HIGH',
  check: (event) => {
    const target = (event.endpoint || '') + JSON.stringify(event.queryParams || {});
    const matches = PATH_TRAVERSAL_PATTERNS.filter(p => p.test(target));
    
    if (matches.length > 0) {
      return {
        detected: true,
        category: 'PATH_TRAVERSAL',
        riskLevel: 'HIGH',
        confidence: 0.9,
        evidence: { endpoint: event.endpoint, matchCount: matches.length, ip: event.ipAddress },
        method: 'SIGNATURE',
      };
    }
    return { detected: false, confidence: 0, evidence: {}, method: 'SIGNATURE' };
  },
};

// ─── Anomalous Volume Detection ───────────────────────────────────────────────

const RATE_ABUSE_THRESHOLD = 500; // requests per minute from single IP

const rateAbuseRule: Rule = {
  id: 'RA-001',
  name: 'Rate Abuse / DDoS Detection',
  category: 'RATE_ABUSE',
  riskLevel: 'HIGH',
  check: (event, ctx) => {
    if (!event.ipAddress) return { detected: false, confidence: 0, evidence: {}, method: 'STATISTICAL' };

    const now = event.timestamp.getTime();
    const history = ctx.ipHistory.get(event.ipAddress) || [];
    const lastMinute = history.filter(t => now - t < 60000);

    if (lastMinute.length > RATE_ABUSE_THRESHOLD) {
      return {
        detected: true,
        category: 'RATE_ABUSE',
        riskLevel: lastMinute.length > 2000 ? 'CRITICAL' : 'HIGH',
        confidence: Math.min(0.98, 0.7 + lastMinute.length / 5000),
        evidence: {
          ip: event.ipAddress,
          requestsPerMinute: lastMinute.length,
          threshold: RATE_ABUSE_THRESHOLD,
        },
        method: 'STATISTICAL',
      };
    }
    return { detected: false, confidence: 0, evidence: {}, method: 'STATISTICAL' };
  },
};

// ─── Privilege Escalation Detection ──────────────────────────────────────────

const PRIVILEGED_ENDPOINTS = [
  '/admin', '/api/admin', '/sudo', '/_internal',
  '/api/users/role', '/api/permissions', '/api/config',
];

const privilegeEscalationRule: Rule = {
  id: 'PE-001',
  name: 'Privilege Escalation Attempt',
  category: 'PRIVILEGE_ESCALATION',
  riskLevel: 'CRITICAL',
  check: (event) => {
    if (!event.endpoint || !event.userId) {
      return { detected: false, confidence: 0, evidence: {}, method: 'RULE_BASED' };
    }
    
    const isPrivileged = PRIVILEGED_ENDPOINTS.some(ep => event.endpoint!.startsWith(ep));
    const wasBlocked = event.statusCode === 403 || event.statusCode === 401;
    
    if (isPrivileged && wasBlocked) {
      return {
        detected: true,
        category: 'PRIVILEGE_ESCALATION',
        riskLevel: 'HIGH',
        confidence: 0.8,
        evidence: {
          userId: event.userId,
          endpoint: event.endpoint,
          statusCode: event.statusCode,
          ip: event.ipAddress,
        },
        method: 'RULE_BASED',
      };
    }
    return { detected: false, confidence: 0, evidence: {}, method: 'RULE_BASED' };
  },
};

// ─── Geo Anomaly Detection ────────────────────────────────────────────────────

const geoAnomalyRule: Rule = {
  id: 'GEO-001',
  name: 'Impossible Travel / Geo Anomaly',
  category: 'GEO_ANOMALY',
  riskLevel: 'HIGH',
  check: (event, ctx) => {
    // Simple heuristic: same user ID, different countries within 1 hour
    if (!event.userId || !event.country) {
      return { detected: false, confidence: 0, evidence: {}, method: 'STATISTICAL' };
    }

    const recentSameUser = ctx.recentEvents.filter(e => 
      e.userId === event.userId && 
      e.country && 
      e.country !== event.country &&
      Math.abs(e.timestamp.getTime() - event.timestamp.getTime()) < 3600000
    );

    if (recentSameUser.length > 0) {
      const countries = [...new Set([event.country, ...recentSameUser.map(e => e.country)])];
      return {
        detected: true,
        category: 'GEO_ANOMALY',
        riskLevel: 'HIGH',
        confidence: 0.85,
        evidence: {
          userId: event.userId,
          countries,
          timeframeHours: 1,
        },
        method: 'STATISTICAL',
      };
    }
    return { detected: false, confidence: 0, evidence: {}, method: 'STATISTICAL' };
  },
};

// ─── Detection Engine ─────────────────────────────────────────────────────────

const ALL_RULES: Rule[] = [
  bruteForceRule,
  sqlInjectionRule,
  pathTraversalRule,
  rateAbuseRule,
  privilegeEscalationRule,
  geoAnomalyRule,
];

export class DetectionEngine {
  private ipHistory: Map<string, number[]> = new Map();
  private userHistory: Map<string, number[]> = new Map();
  private endpointStats: Map<string, number> = new Map();
  private recentEvents: NormalizedLogEvent[] = [];
  private readonly MAX_HISTORY = 10000;

  async analyze(event: NormalizedLogEvent): Promise<DetectionResult[]> {
    this.updateContext(event);

    const context: DetectionContext = {
      recentEvents: this.recentEvents.slice(-500),
      ipHistory: this.ipHistory,
      userHistory: this.userHistory,
      endpointStats: this.endpointStats,
    };

    const results: DetectionResult[] = [];

    for (const rule of ALL_RULES) {
      try {
        const result = rule.check(event, context);
        if (result.detected && result.confidence > 0.3) {
          results.push(result);
          logger.info('Detection triggered', {
            ruleId: rule.id,
            ruleName: rule.name,
            category: result.category,
            riskLevel: result.riskLevel,
            confidence: result.confidence,
            ip: event.ipAddress,
          });
        }
      } catch (err) {
        logger.error('Rule evaluation error', { ruleId: rule.id, error: (err as Error).message });
      }
    }

    return results;
  }

  private updateContext(event: NormalizedLogEvent): void {
    const ts = event.timestamp.getTime();

    if (event.ipAddress) {
      const history = this.ipHistory.get(event.ipAddress) || [];
      history.push(ts);
      // Keep only last 1 hour
      const filtered = history.filter(t => ts - t < 3600000);
      this.ipHistory.set(event.ipAddress, filtered.slice(-1000));
    }

    if (event.userId) {
      const history = this.userHistory.get(event.userId) || [];
      history.push(ts);
      this.userHistory.set(event.userId, history.slice(-500));
    }

    if (event.endpoint) {
      this.endpointStats.set(event.endpoint, (this.endpointStats.get(event.endpoint) || 0) + 1);
    }

    this.recentEvents.push(event);
    if (this.recentEvents.length > this.MAX_HISTORY) {
      this.recentEvents = this.recentEvents.slice(-this.MAX_HISTORY);
    }
  }

  getStats(): Record<string, unknown> {
    return {
      trackedIPs: this.ipHistory.size,
      trackedUsers: this.userHistory.size,
      trackedEndpoints: this.endpointStats.size,
      recentEventsBuffered: this.recentEvents.length,
      activeRules: ALL_RULES.length,
    };
  }
}

export const detectionEngine = new DetectionEngine();
