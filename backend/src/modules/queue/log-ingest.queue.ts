import Queue from 'bull';
import { logger } from '../../shared/utils/logger';

export interface LogIngestJobData {
  organizationId: string;
  sourceId: string;
  event: {
    timestamp: string;
    rawPayload: Record<string, unknown>;
    ipAddress?: string;
    userId?: string;
    endpoint?: string;
    method?: string;
    statusCode?: number;
    userAgent?: string;
    country?: string;
  };
  requestId: string;
  analyzeWithLLM: boolean;
}

const REDIS_URL = process.env.REDIS_URL || 'redis://localhost:6379';
const REDIS_PASSWORD = process.env.REDIS_PASSWORD;

function redisConnectionOptions() {
  return {
    redis: REDIS_PASSWORD
      ? `${REDIS_URL}?password=${encodeURIComponent(REDIS_PASSWORD)}`
      : REDIS_URL,
  };
}

export const logIngestQueue = new Queue<LogIngestJobData>(
  'esc-log-ingest',
  redisConnectionOptions()
);

logIngestQueue.on('error', (err) => {
  logger.error('[QUEUE] Redis/Bull connection error', { error: err.message });
});

logIngestQueue.on('waiting', (jobId) => {
  logger.info(`[QUEUE] Job waiting`, { jobId });
});

export async function enqueueLogEvent(data: LogIngestJobData): Promise<string> {
  const job = await logIngestQueue.add(data, {
    attempts: 3,
    backoff: { type: 'exponential', delay: 1000 },
    removeOnComplete: 1000,
    removeOnFail: 5000,
  });
  logger.info('[QUEUE] Job enqueued', {
    jobId: job.id,
    requestId: data.requestId,
    sourceId: data.sourceId,
  });
  return String(job.id);
}

export async function getQueueHealth(): Promise<Record<string, number>> {
  const [waiting, active, completed, failed, delayed] = await Promise.all([
    logIngestQueue.getWaitingCount(),
    logIngestQueue.getActiveCount(),
    logIngestQueue.getCompletedCount(),
    logIngestQueue.getFailedCount(),
    logIngestQueue.getDelayedCount(),
  ]);
  return { waiting, active, completed, failed, delayed };
}
