import 'express-async-errors';
import express from 'express';
import cors from 'cors';
import compression from 'compression';
import dotenv from 'dotenv';

// Load environment variables first
dotenv.config();

import {
  requestId,
  securityHeaders,
  globalRateLimit,
  requestLogger,
  sanitizeInput,
  errorHandler,
  corsOptions,
} from './core/middleware/security.middleware';
import routes from './routes';
import { logger } from './shared/utils/logger';
import { connectDatabase } from './modules/db/prisma.client';

// ─── Validate critical env vars ───────────────────────────────────────────────

function validateEnvironment(): void {
  const required = ['JWT_SECRET', 'JWT_REFRESH_SECRET'];
  const missing = required.filter(key => !process.env[key]);
  if (missing.length > 0) {
    logger.error('Missing required environment variables', { missing });
    if (process.env.NODE_ENV === 'production') {
      process.exit(1);
    } else {
      logger.warn('Running with missing env vars (dev mode only)');
      process.env.JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_in_production_min_32_chars!!';
      process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'dev_refresh_secret_change_in_production_min_32!!';
    }
  }
}

validateEnvironment();

// ─── App setup ────────────────────────────────────────────────────────────────

const app = express();
const PORT = parseInt(process.env.PORT || '3001');
const API_PREFIX = `/api/${process.env.API_VERSION || 'v1'}`;

// Trust proxy (for correct IP behind load balancer)
app.set('trust proxy', process.env.NODE_ENV === 'production' ? 1 : false);

// ─── Middleware stack (ORDER MATTERS) ─────────────────────────────────────────

app.use(requestId);
app.use(securityHeaders);
app.use(cors(corsOptions()));
app.use(compression());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: false, limit: '10mb' }));
app.use(sanitizeInput);
app.use(globalRateLimit);
app.use(requestLogger);

// ─── Routes ───────────────────────────────────────────────────────────────────

app.use(API_PREFIX, routes);

// 404 handler
app.use((_req, res) => {
  res.status(404).json({
    success: false,
    error: { code: 'NOT_FOUND', message: 'Endpoint not found' },
  });
});

// ─── Error Handler (must be last) ─────────────────────────────────────────────
app.use(errorHandler);

// ─── Graceful shutdown ────────────────────────────────────────────────────────

async function shutdown(signal: string): Promise<void> {
  logger.info(`Received ${signal}. Starting graceful shutdown...`);
  
  // In production: close DB connections, flush queues, etc.
  
  setTimeout(() => {
    logger.error('Graceful shutdown timeout - forcing exit');
    process.exit(1);
  }, 30000);

  process.exit(0);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// ─── Start server ─────────────────────────────────────────────────────────────

const server_start = async () => {
  await connectDatabase();

  const server = app.listen(PORT, () => {
    logger.info('ESC Backend started', {
      port: PORT,
      apiPrefix: API_PREFIX,
      environment: process.env.NODE_ENV || 'development',
      sandboxMode: process.env.SANDBOX_MODE === 'true',
      primaryLLM: process.env.PRIMARY_LLM || 'claude',
      version: '1.0.0',
    });
  });

  server.keepAliveTimeout = 65000;
  server.headersTimeout = 66000;

  return server;
};

server_start().catch((err) => {
  logger.error('Failed to start ESC backend', { error: err.message });
  process.exit(1);
});

export default app;
