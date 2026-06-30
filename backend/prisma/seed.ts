import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

const DEMO_ORG_ID = '00000000-0000-0000-0000-000000000001';
const DEMO_SOURCE_ID = '00000000-0000-0000-0000-000000000002';
const DEMO_USER_ID = '00000000-0000-0000-0000-000000000003';

async function main() {
  console.log('[SEED] Starting ESC database seed...');

  const org = await prisma.organization.upsert({
    where: { id: DEMO_ORG_ID },
    update: {},
    create: {
      id: DEMO_ORG_ID,
      name: 'Demo Organization',
      slug: 'demo-org',
      plan: 'enterprise',
    },
  });
  console.log(`[SEED] Organization ready: ${org.id} (${org.slug})`);

  const passwordHash = await bcrypt.hash('Demo@SecurePass123!', 14);
  const user = await prisma.user.upsert({
    where: { email: 'admin@esc.local' },
    update: {},
    create: {
      id: DEMO_USER_ID,
      email: 'admin@esc.local',
      passwordHash,
      displayName: 'Demo Security Admin',
      role: 'SECURITY_ADMIN',
      organizationId: org.id,
    },
  });
  console.log(`[SEED] User ready: ${user.email} (role: ${user.role})`);

  const source = await prisma.logSource.upsert({
    where: { id: DEMO_SOURCE_ID },
    update: {},
    create: {
      id: DEMO_SOURCE_ID,
      name: 'Default Webhook Ingestion',
      type: 'JSON_WEBHOOK',
      organizationId: org.id,
      isActive: true,
    },
  });
  console.log(`[SEED] LogSource ready: ${source.id} (${source.name})`);

  console.log('[SEED] Done. Use these IDs for testing:');
  console.log(`        organizationId = ${org.id}`);
  console.log(`        sourceId       = ${source.id}`);
  console.log(`        login email    = admin@esc.local`);
  console.log(`        login password = Demo@SecurePass123!`);
}

main()
  .catch((e) => {
    console.error('[SEED] Failed:', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
