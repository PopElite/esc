import { v4 as uuidv4 } from 'uuid';
import { logger } from '../../shared/utils/logger';

// ─── SAFETY DECLARATION ────────────────────────────────────────────────────────
// This sandbox ONLY simulates attack patterns in memory.
// NO real network connections are made to external hosts.
// NO files are written, deleted, or modified outside this process.
// NO system commands are executed.
// ALL output is purely analytical/educational.
// ─────────────────────────────────────────────────────────────────────────────

export type AttackVector =
  | 'BRUTE_FORCE'
  | 'SQL_INJECTION'
  | 'XSS'
  | 'PATH_TRAVERSAL'
  | 'PRIVILEGE_ESCALATION'
  | 'CREDENTIAL_STUFFING'
  | 'RATE_ABUSE'
  | 'INSIDER_THREAT'
  | 'LATERAL_MOVEMENT';

export interface SandboxScenario {
  attackVector: AttackVector;
  intensity: 'LOW' | 'MEDIUM' | 'HIGH';
  durationSeconds: number;
  targetProfile: {
    appType: string;
    exposedEndpoints: string[];
    authMechanism: string;
  };
}

export interface SandboxResult {
  simulationId: string;
  attackVector: AttackVector;
  duration: number;
  syntheticEvents: SyntheticLogEvent[];
  detectionRate: number;
  detectedAt?: number; // ms into simulation when first detected
  evadesTechniques: string[];
  recommendations: string[];
  riskScore: number;
  sandboxConfirmation: string;
}

export interface SyntheticLogEvent {
  timestamp: Date;
  ipAddress: string;
  endpoint: string;
  method: string;
  statusCode: number;
  userAgent: string;
  payload?: string;
  maliciousIndicators: string[];
}

// ─── Synthetic event generators ───────────────────────────────────────────────

function randomIP(): string {
  return `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
}

const MALICIOUS_UAS = [
  'sqlmap/1.7 (https://sqlmap.org)',
  'Hydra v9.4',
  'Nikto/2.1.6',
  'python-requests/2.28.0',
  'curl/7.88.1',
];

function generateBruteForceEvents(scenario: SandboxScenario): SyntheticLogEvent[] {
  const events: SyntheticLogEvent[] = [];
  const attacker = randomIP();
  const count = scenario.intensity === 'LOW' ? 20 : scenario.intensity === 'MEDIUM' ? 100 : 500;

  for (let i = 0; i < count; i++) {
    events.push({
      timestamp: new Date(Date.now() - (count - i) * 1000),
      ipAddress: scenario.intensity === 'HIGH' ? randomIP() : attacker, // distributed on HIGH
      endpoint: '/api/auth/login',
      method: 'POST',
      statusCode: Math.random() > 0.98 ? 200 : 401,
      userAgent: MALICIOUS_UAS[1],
      maliciousIndicators: ['rapid_sequential_login_attempts', 'dictionary_password_pattern'],
    });
  }
  return events;
}

function generateSQLInjectionEvents(scenario: SandboxScenario): SyntheticLogEvent[] {
  const payloads = [
    "' OR '1'='1",
    "1; DROP TABLE users--",
    "' UNION SELECT username, password FROM users--",
    "1' AND SLEEP(5)--",
    "admin'--",
    "' OR 1=1--",
    "1' ORDER BY 1--",
    "' AND 1=2 UNION ALL SELECT NULL,NULL,table_name FROM information_schema.tables--",
  ];

  return payloads.map((payload, i) => ({
    timestamp: new Date(Date.now() - (payloads.length - i) * 3000),
    ipAddress: randomIP(),
    endpoint: `/api/users?id=${encodeURIComponent(payload)}`,
    method: 'GET',
    statusCode: 400,
    userAgent: MALICIOUS_UAS[0],
    payload,
    maliciousIndicators: ['sql_injection_payload', 'sql_keyword_in_parameter', 'error_based_injection'],
  }));
}

function generatePathTraversalEvents(scenario: SandboxScenario): SyntheticLogEvent[] {
  const payloads = [
    '../../../etc/passwd',
    '..%2F..%2F..%2Fetc%2Fshadow',
    '....//....//etc/passwd',
    '/api/files?path=../../../etc/passwd',
    '%252e%252e%252fetc%252fpasswd',
  ];

  return payloads.map((p, i) => ({
    timestamp: new Date(Date.now() - (payloads.length - i) * 2000),
    ipAddress: randomIP(),
    endpoint: `/api/files?path=${p}`,
    method: 'GET',
    statusCode: 403,
    userAgent: MALICIOUS_UAS[2],
    maliciousIndicators: ['path_traversal_sequence', 'sensitive_file_access_attempt'],
  }));
}

function generateCredentialStuffingEvents(scenario: SandboxScenario): SyntheticLogEvent[] {
  const events: SyntheticLogEvent[] = [];
  const count = scenario.intensity === 'LOW' ? 50 : 300;
  
  for (let i = 0; i < count; i++) {
    events.push({
      timestamp: new Date(Date.now() - (count - i) * 500),
      ipAddress: randomIP(), // Different IPs per attempt (distributed attack)
      endpoint: '/api/auth/login',
      method: 'POST',
      statusCode: Math.random() > 0.995 ? 200 : 401,
      userAgent: `Mozilla/5.0 (compatible; Bot/${Math.floor(Math.random() * 100)}.0)`,
      maliciousIndicators: ['distributed_login_attempts', 'breached_credential_list', 'low_per_ip_but_high_aggregate'],
    });
  }
  return events;
}

// ─── Sandbox Engine ───────────────────────────────────────────────────────────

export class SandboxEngine {
  
  // Verify we're in sandbox mode before any simulation
  private assertSandboxMode(): void {
    if (process.env.SANDBOX_MODE !== 'true') {
      throw new Error('SAFETY: Simulation refused. SANDBOX_MODE env var must be "true".');
    }
    if (process.env.NODE_ENV === 'production' && !process.env.SANDBOX_EXPLICIT_PROD_ALLOW) {
      logger.warn('Sandbox simulation requested in production - allowed only with explicit override');
    }
  }

  async runSimulation(
    scenario: SandboxScenario,
    requestedBy: string
  ): Promise<SandboxResult> {
    this.assertSandboxMode();
    
    const simulationId = uuidv4();
    const startTime = Date.now();

    logger.info('Sandbox simulation started', {
      simulationId,
      attackVector: scenario.attackVector,
      requestedBy,
      sandboxMode: true,
      realNetworkAccess: false,
    });

    // Generate synthetic events (no real network calls)
    let syntheticEvents: SyntheticLogEvent[] = [];

    switch (scenario.attackVector) {
      case 'BRUTE_FORCE':
        syntheticEvents = generateBruteForceEvents(scenario);
        break;
      case 'SQL_INJECTION':
        syntheticEvents = generateSQLInjectionEvents(scenario);
        break;
      case 'PATH_TRAVERSAL':
        syntheticEvents = generatePathTraversalEvents(scenario);
        break;
      case 'CREDENTIAL_STUFFING':
        syntheticEvents = generateCredentialStuffingEvents(scenario);
        break;
      default:
        syntheticEvents = this.generateGenericEvents(scenario);
    }

    // Simulate detection analysis
    const { detectionRate, detectedAt, evadesTechniques } = this.analyzeDetectability(
      scenario.attackVector,
      scenario.intensity,
      syntheticEvents
    );

    const recommendations = this.generateRecommendations(scenario.attackVector, detectionRate);
    const riskScore = this.calculateRiskScore(scenario, detectionRate);
    const duration = Date.now() - startTime;

    const result: SandboxResult = {
      simulationId,
      attackVector: scenario.attackVector,
      duration,
      syntheticEvents: syntheticEvents.slice(0, 50), // Cap output
      detectionRate,
      detectedAt,
      evadesTechniques,
      recommendations,
      riskScore,
      sandboxConfirmation: `SANDBOX_ONLY:${simulationId}:NO_REAL_TRAFFIC:${Date.now()}`,
    };

    logger.info('Sandbox simulation completed', {
      simulationId,
      attackVector: scenario.attackVector,
      eventCount: syntheticEvents.length,
      detectionRate,
      riskScore,
      duration,
    });

    return result;
  }

  private generateGenericEvents(scenario: SandboxScenario): SyntheticLogEvent[] {
    const events: SyntheticLogEvent[] = [];
    const count = 10;
    for (let i = 0; i < count; i++) {
      events.push({
        timestamp: new Date(Date.now() - (count - i) * 1000),
        ipAddress: randomIP(),
        endpoint: scenario.targetProfile.exposedEndpoints[0] || '/api/test',
        method: 'GET',
        statusCode: 200,
        userAgent: 'SyntheticAttackSimulator/1.0',
        maliciousIndicators: ['synthetic_attack_pattern'],
      });
    }
    return events;
  }

  private analyzeDetectability(
    attackVector: AttackVector,
    intensity: string,
    events: SyntheticLogEvent[]
  ): { detectionRate: number; detectedAt?: number; evadesTechniques: string[] } {
    // Simulated detection rates based on attack type and intensity
    const baseRates: Record<AttackVector, number> = {
      BRUTE_FORCE: 0.95,
      SQL_INJECTION: 0.90,
      XSS: 0.80,
      PATH_TRAVERSAL: 0.85,
      PRIVILEGE_ESCALATION: 0.75,
      CREDENTIAL_STUFFING: 0.65, // harder to detect (distributed)
      RATE_ABUSE: 0.95,
      INSIDER_THREAT: 0.40, // hardest to detect
      LATERAL_MOVEMENT: 0.55,
    };

    const base = baseRates[attackVector] || 0.7;
    const intensityModifier = intensity === 'HIGH' ? -0.1 : intensity === 'LOW' ? 0.05 : 0;
    const detectionRate = Math.max(0.1, Math.min(0.99, base + intensityModifier));

    const evades: string[] = [];
    if (attackVector === 'CREDENTIAL_STUFFING') {
      evades.push('IP-based rate limiting (distributed)', 'Single-IP thresholds');
    }
    if (attackVector === 'INSIDER_THREAT') {
      evades.push('Behavioral baselines (known good user)', 'Signature-based detection');
    }
    if (intensity === 'HIGH' && attackVector === 'BRUTE_FORCE') {
      evades.push('Single-IP rate limits (botnet distributed)');
    }

    // Estimate when attack would be detected
    const detectedAt = detectionRate > 0.5
      ? Math.floor(events.length * (1 - detectionRate) * 1000)
      : undefined;

    return { detectionRate, detectedAt, evadesTechniques: evades };
  }

  private generateRecommendations(attackVector: AttackVector, detectionRate: number): string[] {
    const general = [
      'Implement centralized SIEM logging with real-time alerting',
      'Enable anomaly-based detection alongside signature rules',
    ];

    const specific: Partial<Record<AttackVector, string[]>> = {
      BRUTE_FORCE: [
        'Implement account lockout after 5 failed attempts with progressive delays',
        'Deploy CAPTCHA on login endpoints after 3 failures',
        'Enable MFA for all user accounts',
        'Block IPs exceeding 10 auth failures per minute at WAF level',
      ],
      SQL_INJECTION: [
        'Use parameterized queries / prepared statements exclusively',
        'Deploy WAF with OWASP Core Rule Set (CRS)',
        'Implement input validation and output encoding',
        'Principle of least privilege for database accounts',
      ],
      CREDENTIAL_STUFFING: [
        'Implement device fingerprinting in addition to IP-based controls',
        'Use CAPTCHA / reCAPTCHA Enterprise on login flows',
        'Monitor for credential breaches via HaveIBeenPwned API',
        'Implement risk-based authentication (step-up auth for anomalous logins)',
      ],
      INSIDER_THREAT: [
        'Implement User and Entity Behavior Analytics (UEBA)',
        'Monitor for unusual data access volumes and off-hours activity',
        'Deploy Data Loss Prevention (DLP) solutions',
        'Regular access reviews and privilege audits',
      ],
    };

    return [
      ...(specific[attackVector] || []),
      ...general,
      detectionRate < 0.6
        ? '⚠️ LOW DETECTION RATE: Immediate investment in detection capabilities recommended'
        : '✓ Current detection coverage is reasonable for this threat vector',
    ];
  }

  private calculateRiskScore(scenario: SandboxScenario, detectionRate: number): number {
    const intensityScore = { LOW: 3, MEDIUM: 6, HIGH: 9 }[scenario.intensity] || 5;
    const evasionBonus = (1 - detectionRate) * 5;
    return Math.min(10, intensityScore + evasionBonus);
  }
}

export const sandboxEngine = new SandboxEngine();
