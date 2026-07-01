import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { v4 as uuidv4 } from 'uuid';
import { authenticate, requireRole, requirePermission, verifyPassword, generateAccessToken, generateRefreshToken } from './modules/auth/auth.service';
import { detectionEngine } from './modules/detection/detection.engine';
import { llmOrchestrator } from './modules/detection/llm.orchestrator';
import { sandboxEngine } from './modules/sandbox/sandbox.engine';
import { logger } from './shared/utils/logger';
import { authRateLimit, ingestRateLimit } from './core/middleware/security.middleware';
import { prisma } from './modules/db/prisma.client';
import { enqueueLogEvent, getQueueHealth } from './modules/queue/log-ingest.queue';

const router = Router();

// ─── Health ───────────────────────────────────────────────────────────────────

router.get('/health', (_req: Request, res: Response) => {
  res.json({
    status: 'healthy',
    service: 'esc-backend',
    version: '1.0.0',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  });
});

router.get('/health/detailed', authenticate, requireRole('SECURITY_ADMIN'), async (_req, res) => {
  const queueHealth = await getQueueHealth();
  const dbOk = await prisma.$queryRaw`SELECT 1`.then(() => true).catch(() => false);
  res.json({
    status: 'healthy',
    detection: detectionEngine.getStats(),
    queue: queueHealth,
    database: dbOk ? 'connected' : 'unreachable',
    memory: process.memoryUsage(),
    uptime: process.uptime(),
    nodeVersion: process.version,
    environment: process.env.NODE_ENV,
    sandbox: process.env.SANDBOX_MODE === 'true',
  });
});

// ─── Auth ─────────────────────────────────────────────────────────────────────

const LoginSchema = z.object({
  email: z.string().email().max(255),
  password: z.string().min(1).max(128),
  totp: z.string().optional(),
});

router.post('/auth/login', authRateLimit, async (req: Request, res: Response) => {
  try {
    const body = LoginSchema.parse(req.body);
    const normalizedEmail = body.email.trim().toLowerCase();
    const normalizedPassword = body.password.replace(/\s+/g, '');

    const user = await prisma.user.findUnique({ where: { email: normalizedEmail } });

    if (!user || !user.isActive) {
      logger.warn('Login failed - user not found or inactive', { email: normalizedEmail, ip: req.ip });
      await new Promise(r => setTimeout(r, 500 + Math.random() * 500));
      res.status(401).json({ success: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' } });
      return;
    }

    if (user.lockedUntil && user.lockedUntil > new Date()) {
      res.status(423).json({ success: false, error: { code: 'ACCOUNT_LOCKED', message: 'Account temporarily locked due to failed attempts' } });
      return;
    }

    const validPassword = await verifyPassword(normalizedPassword, user.passwordHash);

    if (!validPassword) {
      await prisma.user.update({
        where: { id: user.id },
        data: { failedAttempts: { increment: 1 } },
      });
      logger.warn('Login failed - invalid credentials', { email: normalizedEmail, ip: req.ip });
      await new Promise(r => setTimeout(r, 500 + Math.random() * 500));
      res.status(401).json({ success: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' } });
      return;
    }

    const sessionId = uuidv4();
    const accessToken = generateAccessToken({
      sub: user.id,
      email: user.email,
      role: user.role,
      orgId: user.organizationId,
      sessionId,
    });
    const refreshToken = generateRefreshToken(user.id, sessionId);

    await prisma.user.update({
      where: { id: user.id },
      data: { lastLoginAt: new Date(), failedAttempts: 0 },
    });

    await prisma.auditLog.create({
      data: {
        action: 'USER_LOGIN',
        actorId: user.id,
        actorEmail: user.email,
        organizationId: user.organizationId,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'],
        success: true,
      },
    });

    logger.info('User logged in', { userId: user.id, email: user.email, ip: req.ip });

    res.json({
      success: true,
      data: {
        accessToken,
        refreshToken,
        expiresIn: 900,
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
          organizationId: user.organizationId,
        },
      },
    });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Invalid input', details: err.errors } });
    } else {
      throw err;
    }
  }
});

router.post('/auth/logout', authenticate, (req: Request, res: Response) => {
  const user = (req as any).user;
  logger.info('User logged out', { userId: user.id });
  // In production: revoke session in DB + Redis blacklist
  res.json({ success: true, data: { message: 'Logged out successfully' } });
});

// ─── Log Ingestion ────────────────────────────────────────────────────────────

const LogIngestSchema = z.object({
  sourceId: z.string().uuid(),
  analyzeWithLLM: z.boolean().optional().default(true),
  events: z.array(z.object({
    timestamp: z.string().datetime(),
    rawPayload: z.record(z.unknown()),
    ipAddress: z.string().ip().optional(),
    userId: z.string().optional(),
    endpoint: z.string().max(2048).optional(),
    method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']).optional(),
    statusCode: z.number().int().min(100).max(599).optional(),
    userAgent: z.string().max(512).optional(),
    country: z.string().length(2).optional(),
  })).min(1).max(1000),
});

router.post('/logs/ingest', authenticate, ingestRateLimit, requirePermission('logs:ingest'), async (req: Request, res: Response) => {
  try {
    const user = (req as any).user;
    const body = LogIngestSchema.parse(req.body);
    const requestId = (req as any).requestId;

    // Verify the log source exists and belongs to the caller's org
    const source = await prisma.logSource.findUnique({ where: { id: body.sourceId } });
    if (!source) {
      res.status(404).json({ success: false, error: { code: 'SOURCE_NOT_FOUND', message: 'Log source not found' } });
      return;
    }
    if (source.organizationId !== user.organizationId) {
      res.status(403).json({ success: false, error: { code: 'FORBIDDEN', message: 'Log source belongs to a different organization' } });
      return;
    }

    console.log(`\n[INGEST] Received ${body.events.length} event(s) for sourceId=${body.sourceId} requestId=${requestId}`);

    const jobIds: string[] = [];
    for (const event of body.events) {
      const jobId = await enqueueLogEvent({
        organizationId: user.organizationId,
        sourceId: body.sourceId,
        event,
        requestId,
        analyzeWithLLM: body.analyzeWithLLM,
      });
      jobIds.push(jobId);
    }

    await prisma.logSource.update({
      where: { id: source.id },
      data: { lastIngestAt: new Date(), ingestCount: { increment: body.events.length } },
    });

    console.log(`[INGEST] Enqueued ${jobIds.length} job(s): [${jobIds.join(', ')}]`);
    console.log(`[INGEST] Worker process will pick these up asynchronously.\n`);

    res.status(202).json({
      success: true,
      data: {
        accepted: body.events.length,
        jobIds,
        requestId,
        message: 'Events enqueued for processing. Poll GET /api/v1/alerts to see resulting alerts.',
      },
    });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Invalid log format', details: err.errors } });
    } else {
      throw err;
    }
  }
});

router.get('/logs/queue/health', authenticate, requireRole('SECURITY_ADMIN'), async (_req: Request, res: Response) => {
  const health = await getQueueHealth();
  res.json({ success: true, data: health });
});

// ─── Detections / Alerts ──────────────────────────────────────────────────────

router.get('/alerts', authenticate, requirePermission('alerts:read'), async (req: Request, res: Response) => {
  const user = (req as any).user;
  const { status, riskLevel, limit = '50', offset = '0' } = req.query;

  const where: Record<string, unknown> = { organizationId: user.organizationId };
  if (status) where.status = status as string;
  if (riskLevel) where.riskLevel = riskLevel as string;

  const [alerts, total] = await Promise.all([
    prisma.alert.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      take: parseInt(limit as string),
      skip: parseInt(offset as string),
      include: {
        detection: {
          select: {
            category: true,
            confidence: true,
            method: true,
            evidence: true,
            llmModel: true,
            logEvent: { select: { ipAddress: true, endpoint: true, timestamp: true } },
          },
        },
      },
    }),
    prisma.alert.count({ where }),
  ]);

  res.json({
    success: true,
    data: {
      alerts,
      total,
      limit: parseInt(limit as string),
      offset: parseInt(offset as string),
      organizationId: user.organizationId,
    },
  });
});

router.post('/alerts/:id/acknowledge', authenticate, requirePermission('alerts:acknowledge'), async (req: Request, res: Response) => {
  const user = (req as any).user;

  const alert = await prisma.alert.findUnique({ where: { id: req.params.id } });
  if (!alert || alert.organizationId !== user.organizationId) {
    res.status(404).json({ success: false, error: { code: 'NOT_FOUND', message: 'Alert not found' } });
    return;
  }

  const updated = await prisma.alert.update({
    where: { id: req.params.id },
    data: {
      status: 'ACKNOWLEDGED',
      assignedTo: user.id,
      timeline: {
        push: { ts: new Date().toISOString(), event: 'ALERT_ACKNOWLEDGED', actor: user.email },
      },
    },
  });

  await prisma.auditLog.create({
    data: {
      action: 'ALERT_ACKNOWLEDGED',
      actorId: user.id,
      actorEmail: user.email,
      targetType: 'Alert',
      targetId: alert.id,
      organizationId: user.organizationId,
      success: true,
    },
  });

  logger.info('Alert acknowledged', { alertId: req.params.id, userId: user.id });
  res.json({ success: true, data: updated });
});

// ─── LLM Analysis ─────────────────────────────────────────────────────────────

const AnalyzeSchema = z.object({
  logData: z.record(z.unknown()),
  context: z.object({
    ruleTriggered: z.string().optional(),
    category: z.string().optional(),
    evidence: z.record(z.unknown()).optional(),
  }).optional(),
});

router.post('/analysis/event', authenticate, requirePermission('detections:read'), async (req: Request, res: Response) => {
  try {
    const body = AnalyzeSchema.parse(req.body);
    const analysis = await llmOrchestrator.analyzeSecurityEvent(
      body.logData,
      body.context || {}
    );
    
    logger.info('LLM analysis completed', {
      provider: analysis.provider,
      model: analysis.model,
      riskLevel: analysis.riskLevel,
      confidence: analysis.confidence,
      userId: (req as any).user?.id,
    });

    res.json({ success: true, data: analysis });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Invalid input', details: err.errors } });
    } else {
      throw err;
    }
  }
});

router.post('/analysis/mitigation', authenticate, requirePermission('mitigations:propose'), async (req: Request, res: Response) => {
  try {
    const { alert } = z.object({ alert: z.record(z.unknown()) }).parse(req.body);
    const plan = await llmOrchestrator.generateMitigationPlan(alert);
    
    logger.info('Mitigation plan generated', {
      userId: (req as any).user?.id,
      alertRef: alert.id || 'unknown',
    });

    res.json({ success: true, data: plan });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Invalid input' } });
    } else {
      throw err;
    }
  }
});

// ─── Sandbox ──────────────────────────────────────────────────────────────────

const SandboxSchema = z.object({
  attackVector: z.enum(['BRUTE_FORCE', 'SQL_INJECTION', 'XSS', 'PATH_TRAVERSAL', 'PRIVILEGE_ESCALATION', 'CREDENTIAL_STUFFING', 'RATE_ABUSE', 'INSIDER_THREAT', 'LATERAL_MOVEMENT']),
  intensity: z.enum(['LOW', 'MEDIUM', 'HIGH']),
  durationSeconds: z.number().min(1).max(300),
  targetProfile: z.object({
    appType: z.string().max(100),
    exposedEndpoints: z.array(z.string().max(255)).max(20),
    authMechanism: z.string().max(100),
  }),
});

router.post('/sandbox/simulate', authenticate, requirePermission('sandbox:run'), async (req: Request, res: Response) => {
  try {
    const user = (req as any).user;
    
    if (process.env.SANDBOX_MODE !== 'true') {
      res.status(503).json({
        success: false,
        error: { code: 'SANDBOX_DISABLED', message: 'Sandbox mode is not enabled in this environment.' }
      });
      return;
    }

    const scenario = SandboxSchema.parse(req.body);
    
    logger.info('Sandbox simulation requested', {
      userId: user.id,
      orgId: user.organizationId,
      attackVector: scenario.attackVector,
      intensity: scenario.intensity,
    });

    const result = await sandboxEngine.runSimulation(scenario, user.id);
    
    res.json({
      success: true,
      data: {
        ...result,
        disclaimer: 'This simulation is purely synthetic. No real network traffic was generated. All attack patterns were simulated in-memory only.',
      },
    });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ success: false, error: { code: 'VALIDATION_ERROR', message: 'Invalid scenario configuration', details: err.errors } });
    } else {
      throw err;
    }
  }
});

// ─── Dashboard Stats ──────────────────────────────────────────────────────────

router.get('/dashboard/stats', authenticate, requirePermission('alerts:read'), async (req: Request, res: Response) => {
  const user = (req as any).user;
  const since24h = new Date(Date.now() - 24 * 3600 * 1000);

  const [alerts24h, byCategory, queueHealth, totalLogEvents] = await Promise.all([
    prisma.alert.findMany({
      where: { organizationId: user.organizationId, createdAt: { gte: since24h } },
      select: { riskLevel: true },
    }),
    prisma.detection.groupBy({
      by: ['category'],
      _count: { category: true },
      where: { logEvent: { source: { organizationId: user.organizationId } } },
    }),
    getQueueHealth(),
    prisma.logEvent.count({ where: { source: { organizationId: user.organizationId } } }),
  ]);

  const counts = { total: alerts24h.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const a of alerts24h) {
    if (a.riskLevel === 'CRITICAL') counts.critical++;
    else if (a.riskLevel === 'HIGH') counts.high++;
    else if (a.riskLevel === 'MEDIUM') counts.medium++;
    else counts.low++;
  }

  res.json({
    success: true,
    data: {
      alertsLast24h: counts,
      alertsByCategory: Object.fromEntries(byCategory.map((c: { category: string; _count: { category: number } }) => [c.category, c._count.category])),
      totalLogEventsIngested: totalLogEvents,
      detectionEngineStats: detectionEngine.getStats(),
      queueHealth,
    },
  });
});

// ─── Audit Logs ───────────────────────────────────────────────────────────────

router.get('/audit', authenticate, requireRole('SECURITY_ADMIN'), async (req: Request, res: Response) => {
  const user = (req as any).user;
  const { limit = '50', offset = '0' } = req.query;

  const [logs, total] = await Promise.all([
    prisma.auditLog.findMany({
      where: { organizationId: user.organizationId },
      orderBy: { createdAt: 'desc' },
      take: parseInt(limit as string),
      skip: parseInt(offset as string),
    }),
    prisma.auditLog.count({ where: { organizationId: user.organizationId } }),
  ]);

  res.json({
    success: true,
    data: { logs, total, organizationId: user.organizationId },
  });
});

export default router;
