/**
 * ESC Worker Process
 * ───────────────────
 * Standalone process consuming jobs from the `esc-log-ingest` Bull queue.
 * Runs the FULL pipeline for every log event:
 *
 *   1. Normalize the raw event
 *   2. Persist LogEvent row in PostgreSQL
 *   3. Run DetectionEngine (rule-based / statistical / signature)
 *   4. If a detection fires: optionally call LLMOrchestrator (Claude → GPT → Ollama)
 *   5. Persist Detection row
 *   6. Persist Alert row (this is what GET /api/v1/alerts reads from)
 *   7. Write an AuditLog entry
 *
 * Run with: npm run worker  (or `node dist/worker.js` in production)
 */
import dotenv from 'dotenv';
dotenv.config();

import Queue from 'bull';
import { prisma, connectDatabase, disconnectDatabase } from './modules/db/prisma.client';
import { detectionEngine } from './modules/detection/detection.engine';
import { llmOrchestrator } from './modules/detection/llm.orchestrator';
import { generateLogFingerprint } from './shared/utils/crypto';
import { logger } from './shared/utils/logger';
import { LogIngestJobData } from './modules/queue/log-ingest.queue';
import { NormalizedLogEvent } from './shared/types';

const REDIS_URL = process.env.REDIS_URL || 'redis://localhost:6379';
const REDIS_PASSWORD = process.env.REDIS_PASSWORD;

function redisConnectionOptions() {
  return {
    redis: REDIS_PASSWORD
      ? `${REDIS_URL}?password=${encodeURIComponent(REDIS_PASSWORD)}`
      : REDIS_URL,
  };
}

const queue = new Queue<LogIngestJobData>('esc-log-ingest', redisConnectionOptions());

const RISK_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

function pickHighestRisk<T extends { riskLevel?: string }>(items: T[]): T {
  return items.sort(
    (a, b) =>
      RISK_ORDER.indexOf(a.riskLevel || 'INFO') - RISK_ORDER.indexOf(b.riskLevel || 'INFO')
  )[0];
}

const CONCURRENCY = parseInt(process.env.WORKER_CONCURRENCY || '5');

queue.process(CONCURRENCY, async (job) => {
  const { organizationId, sourceId, event, requestId, analyzeWithLLM } = job.data;
  const pipelineStart = Date.now();

  console.log(`\n[PIPELINE] ─────────────────────────────────────────────`);
  console.log(`[PIPELINE] job=${job.id} requestId=${requestId}`);
  console.log(`[PIPELINE] STEP 1/7  -> normalizing event`);

  const normalized: NormalizedLogEvent = {
    timestamp: new Date(event.timestamp),
    ipAddress: event.ipAddress,
    userId: event.userId,
    endpoint: event.endpoint,
    method: event.method,
    statusCode: event.statusCode,
    userAgent: event.userAgent,
    country: event.country,
  };

  const fingerprint = generateLogFingerprint({
    ts: event.timestamp,
    ip: event.ipAddress,
    endpoint: event.endpoint,
    method: event.method,
    status: event.statusCode,
  });

  console.log(`[PIPELINE] STEP 2/7  -> persisting LogEvent (fingerprint=${fingerprint.slice(0, 12)}...)`);

  let logEventRow;
  try {
    logEventRow = await prisma.logEvent.create({
      data: {
        sourceId,
        rawPayload: event.rawPayload as object,
        normalized: normalized as unknown as object,
        severity: 'INFO',
        timestamp: normalized.timestamp,
        ipAddress: event.ipAddress,
        userId: event.userId,
        endpoint: event.endpoint,
        statusCode: event.statusCode,
        method: event.method,
        userAgent: event.userAgent,
        country: event.country,
        fingerprint,
        isProcessed: false,
      },
    });
  } catch (err) {
    console.error(`[PIPELINE] FAILED to persist LogEvent:`, (err as Error).message);
    throw err;
  }

  console.log(`[PIPELINE] STEP 3/7  -> running detection engine`);
  const detectionResults = await detectionEngine.analyze(normalized);

  if (detectionResults.length === 0) {
    console.log(`[PIPELINE] STEP 4/7  -> no detections triggered, marking processed`);
    await prisma.logEvent.update({
      where: { id: logEventRow.id },
      data: { isProcessed: true, processedAt: new Date() },
    });
    console.log(`[PIPELINE] DONE (clean event) in ${Date.now() - pipelineStart}ms`);
    console.log(`[PIPELINE] ─────────────────────────────────────────────\n`);
    return { logEventId: logEventRow.id, detections: 0, alertId: null };
  }

  const topDetection = pickHighestRisk(detectionResults);
  console.log(
    `[PIPELINE] STEP 4/7  -> detection fired: category=${topDetection.category} risk=${topDetection.riskLevel} confidence=${topDetection.confidence.toFixed(2)} method=${topDetection.method}`
  );

  let llmAnalysis: object | null = null;
  let llmModel: string | null = null;

  if (analyzeWithLLM) {
    console.log(`[PIPELINE] STEP 5/7  -> calling LLM orchestrator (Claude -> GPT -> Ollama)`);
    try {
      const analysis = await llmOrchestrator.analyzeSecurityEvent(
        { ...event.rawPayload, ipAddress: event.ipAddress, endpoint: event.endpoint },
        {
          ruleTriggered: topDetection.method,
          category: topDetection.category,
          evidence: topDetection.evidence,
        }
      );
      llmAnalysis = analysis as unknown as object;
      llmModel = `${analysis.provider}/${analysis.model}`;
      console.log(
        `[PIPELINE] STEP 5/7  -> LLM analysis complete: provider=${analysis.provider} riskLevel=${analysis.riskLevel} confidence=${analysis.confidence}`
      );
    } catch (err) {
      console.error(`[PIPELINE] LLM analysis failed, continuing without it:`, (err as Error).message);
    }
  } else {
    console.log(`[PIPELINE] STEP 5/7  -> skipped (analyzeWithLLM=false)`);
  }

  console.log(`[PIPELINE] STEP 6/7  -> persisting Detection + Alert rows`);

  const detectionRow = await prisma.detection.create({
    data: {
      logEventId: logEventRow.id,
      category: topDetection.category as never,
      riskLevel: (topDetection.riskLevel || 'MEDIUM') as never,
      confidence: topDetection.confidence,
      method: topDetection.method as never,
      evidence: topDetection.evidence as object,
      llmAnalysis: llmAnalysis || undefined,
      llmModel: llmModel || undefined,
    },
  });

  const alertRow = await prisma.alert.create({
    data: {
      detectionId: detectionRow.id,
      organizationId,
      title: `${(topDetection.category || 'unknown').replace(/_/g, ' ')} detected`,
      summary:
        (llmAnalysis as { summary?: string } | null)?.summary ||
        `Automated rule "${topDetection.method}" triggered with ${(topDetection.confidence * 100).toFixed(0)}% confidence. Evidence: ${JSON.stringify(topDetection.evidence)}`,
      riskLevel: (topDetection.riskLevel || 'MEDIUM') as never,
      status: 'OPEN',
      mitigations: llmAnalysis
        ? (((llmAnalysis as { mitigationRecommendations?: unknown[] }).mitigationRecommendations || []) as object[])
        : [],
      timeline: [
        {
          ts: new Date().toISOString(),
          event: 'ALERT_CREATED',
          source: 'pipeline_worker',
          requestId,
        },
      ],
    },
  });

  await prisma.logEvent.update({
    where: { id: logEventRow.id },
    data: { isProcessed: true, processedAt: new Date() },
  });

  await prisma.auditLog.create({
    data: {
      action: 'SUSPICIOUS_ACTIVITY',
      targetType: 'Alert',
      targetId: alertRow.id,
      organizationId,
      metadata: {
        category: topDetection.category,
        riskLevel: topDetection.riskLevel,
        confidence: topDetection.confidence,
        requestId,
      },
      success: true,
    },
  });

  console.log(`[PIPELINE] STEP 7/7  -> alert persisted: id=${alertRow.id} status=OPEN`);
  console.log(`[PIPELINE] DONE (alert created) in ${Date.now() - pipelineStart}ms`);
  console.log(`[PIPELINE] ─────────────────────────────────────────────\n`);

  return {
    logEventId: logEventRow.id,
    detectionId: detectionRow.id,
    alertId: alertRow.id,
    riskLevel: topDetection.riskLevel,
  };
});

queue.on('completed', (job, result) => {
  logger.info('[WORKER] Job completed', { jobId: job.id, result });
});

queue.on('failed', (job, err) => {
  logger.error('[WORKER] Job failed', { jobId: job.id, error: err.message, attempts: job.attemptsMade });
});

queue.on('stalled', (job) => {
  logger.warn('[WORKER] Job stalled', { jobId: job.id });
});

async function start(): Promise<void> {
  console.log('═══════════════════════════════════════════════════');
  console.log('  ESC Worker - Security Event Pipeline Processor');
  console.log('═══════════════════════════════════════════════════');
  await connectDatabase();
  console.log(`[WORKER] Listening on queue "esc-log-ingest" (concurrency=${CONCURRENCY})`);
  console.log(`[WORKER] Redis: ${REDIS_URL}`);
  console.log(`[WORKER] Primary LLM: ${process.env.PRIMARY_LLM || 'claude'}`);
  console.log('[WORKER] Ready. Waiting for jobs...\n');
}

async function shutdown(signal: string): Promise<void> {
  logger.info(`[WORKER] Received ${signal}, shutting down gracefully...`);
  await queue.close();
  await disconnectDatabase();
  process.exit(0);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

start().catch((err) => {
  logger.error('[WORKER] Failed to start', { error: err.message });
  process.exit(1);
});
