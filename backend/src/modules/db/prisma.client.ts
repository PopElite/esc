import { PrismaClient } from '@prisma/client';
import { logger } from '../../shared/utils/logger';

declare global {
  // eslint-disable-next-line no-var
  var __escPrisma: PrismaClient | undefined;
}

export const prisma =
  global.__escPrisma ||
  new PrismaClient({
    log: [
      { emit: 'event', level: 'error' },
      { emit: 'event', level: 'warn' },
    ],
  });

prisma.$on('error' as never, (e: unknown) => {
  logger.error('Prisma error', { error: e });
});
prisma.$on('warn' as never, (e: unknown) => {
  logger.warn('Prisma warning', { warning: e });
});

if (process.env.NODE_ENV !== 'production') {
  global.__escPrisma = prisma;
}

export async function connectDatabase(): Promise<void> {
  let attempts = 0;
  const maxAttempts = 10;
  while (attempts < maxAttempts) {
    try {
      await prisma.$connect();
      logger.info('PostgreSQL connected via Prisma');
      return;
    } catch (err) {
      attempts++;
      logger.warn(`PostgreSQL connection attempt ${attempts}/${maxAttempts} failed`, {
        error: (err as Error).message,
      });
      if (attempts >= maxAttempts) {
        logger.error('PostgreSQL connection failed after max attempts');
        throw err;
      }
      await new Promise((r) => setTimeout(r, 2000 * attempts));
    }
  }
}

export async function disconnectDatabase(): Promise<void> {
  await prisma.$disconnect();
  logger.info('PostgreSQL disconnected');
}
