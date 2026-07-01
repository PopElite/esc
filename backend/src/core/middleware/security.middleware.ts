import { Request, Response, NextFunction } from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { v4 as uuidv4 } from 'uuid';
import { logger } from '../../shared/utils/logger';

// ─── Request ID ────────────────────────────────────────────────────────────────

export function requestId(req: Request, res: Response, next: NextFunction): void {
  const id = (req.headers['x-request-id'] as string) || uuidv4();
  (req as any).requestId = id;
  (req as any).startTime = Date.now();
  res.setHeader('x-request-id', id);
  next();
}

// ─── Security Headers ──────────────────────────────────────────────────────────

export const securityHeaders = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      mediaSrc: ["'none'"],
      frameSrc: ["'none'"],
    },
  },
  crossOriginEmbedderPolicy: true,
  crossOriginOpenerPolicy: true,
  crossOriginResourcePolicy: { policy: 'same-origin' },
  dnsPrefetchControl: { allow: false },
  frameguard: { action: 'deny' },
  hidePoweredBy: true,
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  ieNoOpen: true,
  noSniff: true,
  originAgentCluster: true,
  permittedCrossDomainPolicies: false,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  xssFilter: true,
});

// ─── Rate Limiters (tiered) ───────────────────────────────────────────────────

export const globalRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '100'),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.ip || 'unknown',
  handler: (req, res) => {
    logger.warn('Rate limit exceeded', { ip: req.ip, path: req.path });
    res.status(429).json({
      success: false,
      error: { code: 'RATE_LIMITED', message: 'Too many requests. Please slow down.' },
    });
  },
});

export const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10, // Very strict for auth endpoints
  keyGenerator: (req) => `${req.ip}:${(req.body?.email || '').toLowerCase()}`,
  handler: (req, res) => {
    logger.warn('Auth rate limit exceeded', { ip: req.ip, email: req.body?.email });
    res.status(429).json({
      success: false,
      error: { code: 'AUTH_RATE_LIMITED', message: 'Too many authentication attempts.' },
    });
  },
});

export const ingestRateLimit = rateLimit({
  windowMs: 60 * 1000,
  max: 10000, // High for log ingestion
  keyGenerator: (req) => (req as any).user?.organizationId || req.ip || 'unknown',
});

// ─── Request Logging ───────────────────────────────────────────────────────────

export function requestLogger(req: Request, res: Response, next: NextFunction): void {
  res.on('finish', () => {
    const duration = Date.now() - ((req as any).startTime || Date.now());
    const user = (req as any).user;

    logger.info('HTTP', {
      requestId: (req as any).requestId,
      method: req.method,
      path: req.path,
      statusCode: res.statusCode,
      duration,
      ip: req.ip,
      userId: user?.id,
      orgId: user?.organizationId,
    });

    // Flag suspicious patterns
    if (res.statusCode === 401 || res.statusCode === 403) {
      logger.warn('Auth/Authz failure', {
        requestId: (req as any).requestId,
        method: req.method,
        path: req.path,
        ip: req.ip,
        statusCode: res.statusCode,
      });
    }
  });
  next();
}

// ─── Input Sanitization ────────────────────────────────────────────────────────

export function sanitizeInput(req: Request, res: Response, next: NextFunction): void {
  // Reject requests with suspiciously large bodies
  const contentLength = parseInt(req.headers['content-length'] || '0');
  if (contentLength > 10 * 1024 * 1024) { // 10MB limit
    res.status(413).json({
      success: false,
      error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body too large' },
    });
    return;
  }

  // Block null bytes in query strings
  const queryStr = req.url;
  if (queryStr.includes('\0') || queryStr.includes('%00')) {
    logger.warn('Null byte injection attempt', { ip: req.ip, url: req.url });
    res.status(400).json({
      success: false,
      error: { code: 'INVALID_REQUEST', message: 'Invalid request' },
    });
    return;
  }

  next();
}

// ─── Error Handler ─────────────────────────────────────────────────────────────

export function errorHandler(
  err: Error,
  req: Request,
  res: Response,
  _next: NextFunction
): void {
  const requestId = (req as any).requestId;
  const user = (req as any).user;

  logger.error('Unhandled error', {
    requestId,
    error: err.message,
    stack: process.env.NODE_ENV !== 'production' ? err.stack : undefined,
    userId: user?.id,
    path: req.path,
    method: req.method,
  });

  // Never leak stack traces in production
  if (process.env.NODE_ENV === 'production') {
    res.status(500).json({
      success: false,
      error: { code: 'INTERNAL_ERROR', message: 'An internal error occurred', requestId },
    });
  } else {
    res.status(500).json({
      success: false,
      error: { code: 'INTERNAL_ERROR', message: err.message, stack: err.stack, requestId },
    });
  }
}

// ─── CORS ─────────────────────────────────────────────────────────────────────

export function corsOptions() {
  const defaultOrigins = [
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'http://0.0.0.0:3000',
  ];
  const configuredOrigins = new Set(
    [...defaultOrigins, ...((process.env.CORS_ORIGINS || 'http://localhost:3000').split(',').map((value) => value.trim()).filter(Boolean))]
  );

  return {
    origin: (origin: string | undefined, callback: (err: Error | null, allow?: boolean) => void) => {
      if (!origin) {
        callback(null, true);
        return;
      }

      const normalizedOrigin = origin.trim();
      const isLocalHost = /^(https?:\/\/)(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$/.test(normalizedOrigin);

      if (configuredOrigins.has(normalizedOrigin) || isLocalHost) {
        callback(null, true);
      } else {
        logger.warn('CORS blocked', { origin: normalizedOrigin });
        callback(new Error('Not allowed by CORS'));
      }
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'x-request-id', 'x-api-key'],
    exposedHeaders: ['x-request-id'],
    maxAge: 3600,
  };
}
