import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { Request, Response, NextFunction } from 'express';
import { logger } from '../../shared/utils/logger';

export type Role = 'SUPER_ADMIN' | 'SECURITY_ADMIN' | 'ANALYST' | 'READ_ONLY' | 'SERVICE_ACCOUNT';

export interface JWTPayload {
  sub: string;           // user ID
  email: string;
  role: Role;
  orgId: string;
  sessionId: string;
  iat: number;
  exp: number;
  jti: string;           // JWT ID for revocation
}

// Role hierarchy: higher index = more permissions
const ROLE_HIERARCHY: Role[] = ['READ_ONLY', 'ANALYST', 'SECURITY_ADMIN', 'SUPER_ADMIN'];

export function hasPermission(userRole: Role, requiredRole: Role): boolean {
  if (userRole === 'SERVICE_ACCOUNT') return false; // service accounts use API keys only
  const userIdx = ROLE_HIERARCHY.indexOf(userRole);
  const reqIdx = ROLE_HIERARCHY.indexOf(requiredRole);
  return userIdx >= reqIdx;
}

// Fine-grained resource permissions
const PERMISSIONS: Record<Role, string[]> = {
  SUPER_ADMIN: ['*'],
  SECURITY_ADMIN: [
    'alerts:*', 'detections:*', 'rules:*',
    'logs:read', 'logs:ingest',
    'sandbox:run', 'sandbox:read',
    'mitigations:propose', 'mitigations:apply',
    'users:read', 'audit:read',
  ],
  ANALYST: [
    'alerts:read', 'alerts:acknowledge', 'alerts:comment',
    'detections:read', 'detections:review',
    'logs:read', 'sandbox:read',
    'mitigations:propose',
  ],
  READ_ONLY: ['alerts:read', 'detections:read', 'logs:read'],
  SERVICE_ACCOUNT: ['logs:ingest'],
};

export function checkPermission(role: Role, permission: string): boolean {
  const perms = PERMISSIONS[role] || [];
  if (perms.includes('*')) return true;
  
  const [resource, action] = permission.split(':');
  return perms.includes(permission) || perms.includes(`${resource}:*`);
}

// ─── Token generation ─────────────────────────────────────────────────────────

export function generateAccessToken(payload: Omit<JWTPayload, 'iat' | 'exp' | 'jti'>): string {
  const jti = require('crypto').randomBytes(16).toString('hex');
  const options: jwt.SignOptions = {
    expiresIn: (process.env.JWT_EXPIRY || '15m') as jwt.SignOptions['expiresIn'],
    algorithm: 'HS256',
  };
  return jwt.sign({ ...payload, jti }, process.env.JWT_SECRET as string, options);
}

export function generateRefreshToken(userId: string, sessionId: string): string {
  const options: jwt.SignOptions = {
    expiresIn: (process.env.JWT_REFRESH_EXPIRY || '7d') as jwt.SignOptions['expiresIn'],
    algorithm: 'HS256',
  };
  return jwt.sign(
    { sub: userId, sessionId, type: 'refresh' },
    process.env.JWT_REFRESH_SECRET as string,
    options
  );
}

export function verifyAccessToken(token: string): JWTPayload {
  return jwt.verify(token, process.env.JWT_SECRET!) as JWTPayload;
}

export function verifyRefreshToken(token: string): { sub: string; sessionId: string } {
  return jwt.verify(token, process.env.JWT_REFRESH_SECRET!) as { sub: string; sessionId: string };
}

// ─── Middleware ────────────────────────────────────────────────────────────────

export function authenticate(req: Request, res: Response, next: NextFunction): void {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) {
      res.status(401).json({ success: false, error: { code: 'AUTH_REQUIRED', message: 'Authentication required' } });
      return;
    }

    const token = authHeader.substring(7);
    const payload = verifyAccessToken(token);

    (req as any).user = {
      id: payload.sub,
      email: payload.email,
      role: payload.role,
      organizationId: payload.orgId,
      sessionId: payload.sessionId,
      jti: payload.jti,
    };

    next();
  } catch (err) {
    if (err instanceof jwt.TokenExpiredError) {
      res.status(401).json({ success: false, error: { code: 'TOKEN_EXPIRED', message: 'Token expired' } });
    } else if (err instanceof jwt.JsonWebTokenError) {
      res.status(401).json({ success: false, error: { code: 'TOKEN_INVALID', message: 'Invalid token' } });
    } else {
      logger.error('Auth middleware error', { err });
      res.status(500).json({ success: false, error: { code: 'AUTH_ERROR', message: 'Authentication failed' } });
    }
  }
}

export function requireRole(role: Role) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const user = (req as any).user;
    if (!user) {
      res.status(401).json({ success: false, error: { code: 'AUTH_REQUIRED', message: 'Authentication required' } });
      return;
    }
    if (!hasPermission(user.role, role)) {
      logger.warn('Insufficient permissions', {
        userId: user.id,
        userRole: user.role,
        requiredRole: role,
        path: req.path,
      });
      res.status(403).json({ success: false, error: { code: 'FORBIDDEN', message: 'Insufficient permissions' } });
      return;
    }
    next();
  };
}

export function requirePermission(permission: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const user = (req as any).user;
    if (!user || !checkPermission(user.role, permission)) {
      res.status(403).json({ success: false, error: { code: 'FORBIDDEN', message: `Missing permission: ${permission}` } });
      return;
    }
    next();
  };
}

// ─── Password utilities ────────────────────────────────────────────────────────

const MIN_ENTROPY_BITS = 70;

export async function hashPassword(password: string): Promise<string> {
  validatePasswordStrength(password);
  return bcrypt.hash(password, 14); // cost factor 14 for production
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export function validatePasswordStrength(password: string): void {
  const errors: string[] = [];
  if (password.length < 12) errors.push('Minimum 12 characters');
  if (!/[A-Z]/.test(password)) errors.push('At least one uppercase letter');
  if (!/[a-z]/.test(password)) errors.push('At least one lowercase letter');
  if (!/[0-9]/.test(password)) errors.push('At least one number');
  if (!/[^A-Za-z0-9]/.test(password)) errors.push('At least one special character');
  
  if (errors.length > 0) {
    throw new Error(`Password requirements not met: ${errors.join(', ')}`);
  }
}
