#!/usr/bin/env node
/**
 * ESC End-to-End Pipeline Test
 * ─────────────────────────────
 * 1. Logs in as the seeded demo admin
 * 2. Sends a batch of log events (clean + malicious patterns) to /logs/ingest
 * 3. Polls /alerts until the worker has produced alerts (or timeout)
 * 4. Prints the resulting alerts
 *
 * Usage:
 *   node scripts/test-ingestion.js
 *   API_BASE=http://localhost:3001/api/v1 node scripts/test-ingestion.js
 */

const API_BASE = process.env.API_BASE || 'http://localhost:3001/api/v1';
const SOURCE_ID = process.env.SOURCE_ID || '00000000-0000-0000-0000-000000000002';
const EMAIL = process.env.LOGIN_EMAIL || 'admin@esc.local';
const PASSWORD = process.env.LOGIN_PASSWORD || 'Demo@SecurePass123!';

async function http(path, opts = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      ...(opts.headers || {}),
    },
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, body: json };
}

function nowIso() {
  return new Date().toISOString();
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function main() {
  console.log('=== ESC End-to-End Pipeline Test ===\n');

  // ── 1. Login ────────────────────────────────────────────────────────────────
  console.log(`[1/4] Logging in as ${EMAIL}...`);
  const login = await http('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  });

  if (login.status !== 200) {
    console.error('Login failed:', JSON.stringify(login.body, null, 2));
    console.error('\nDid you run the seed script first?');
    console.error('  docker-compose exec backend npm run db:seed');
    process.exit(1);
  }

  const token = login.body.data.accessToken;
  const orgId = login.body.data.user.organizationId;
  console.log(`      OK. orgId=${orgId}\n`);

  const authHeaders = { Authorization: `Bearer ${token}` };

  // ── 2. Build a batch of events: some clean, some attack patterns ──────────────
  const bruteForceAttemptsIP = '203.0.113.77';
  const bruteForceEvents = Array.from({ length: 15 }, (_, i) => ({
    timestamp: new Date(Date.now() - (15 - i) * 1000).toISOString(),
    rawPayload: { msg: 'failed login attempt', attempt: i + 1 },
    ipAddress: bruteForceAttemptsIP,
    endpoint: '/api/auth/login',
    method: 'POST',
    statusCode: 401,
    userAgent: 'Hydra v9.4',
  }));

  const sqlInjectionEvent = {
    timestamp: nowIso(),
    rawPayload: { msg: 'suspicious query param' },
    ipAddress: '198.51.100.23',
    endpoint: "/api/users?id=1' OR '1'='1",
    method: 'GET',
    statusCode: 400,
    userAgent: 'sqlmap/1.7',
  };

  const pathTraversalEvent = {
    timestamp: nowIso(),
    rawPayload: { msg: 'file access attempt' },
    ipAddress: '198.51.100.45',
    endpoint: '/api/files?path=../../../etc/passwd',
    method: 'GET',
    statusCode: 403,
    userAgent: 'Nikto/2.1.6',
  };

  const cleanEvent = {
    timestamp: nowIso(),
    rawPayload: { msg: 'normal page view' },
    ipAddress: '10.0.0.5',
    endpoint: '/dashboard',
    method: 'GET',
    statusCode: 200,
    userAgent: 'Mozilla/5.0',
  };

  const events = [...bruteForceEvents, sqlInjectionEvent, pathTraversalEvent, cleanEvent];

  console.log(`[2/4] Ingesting ${events.length} events (${bruteForceEvents.length} brute-force, 1 SQLi, 1 path-traversal, 1 clean)...`);
  const ingest = await http('/logs/ingest', {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({
      sourceId: SOURCE_ID,
      analyzeWithLLM: true,
      events,
    }),
  });

  if (ingest.status !== 202) {
    console.error('Ingestion failed:', JSON.stringify(ingest.body, null, 2));
    process.exit(1);
  }
  console.log(`      Accepted: ${ingest.body.data.accepted} events, ${ingest.body.data.jobIds.length} jobs queued\n`);

  // ── 3. Poll alerts until we see results or timeout ────────────────────────────
  console.log('[3/4] Waiting for worker to process pipeline (polling /alerts)...');
  const maxWaitMs = 30000;
  const pollIntervalMs = 1500;
  let elapsed = 0;
  let alerts = [];

  while (elapsed < maxWaitMs) {
    await sleep(pollIntervalMs);
    elapsed += pollIntervalMs;
    const res = await http('/alerts?limit=20', { headers: authHeaders });
    if (res.status === 200) {
      alerts = res.body.data.alerts;
      process.stdout.write(`\r      ...${(elapsed / 1000).toFixed(1)}s elapsed, ${alerts.length} alert(s) found so far`);
      if (alerts.length >= 2) break; // expect at least brute-force + sqli/traversal
    }
  }
  console.log('\n');

  // ── 4. Print results ───────────────────────────────────────────────────────────
  console.log(`[4/4] Final alert count: ${alerts.length}\n`);

  if (alerts.length === 0) {
    console.error('NO ALERTS WERE CREATED. Check that the worker process is running:');
    console.error('  docker-compose logs -f worker');
    process.exit(1);
  }

  for (const alert of alerts) {
    console.log('────────────────────────────────────────────────────');
    console.log(`Title:      ${alert.title}`);
    console.log(`Risk:       ${alert.riskLevel}`);
    console.log(`Status:     ${alert.status}`);
    console.log(`Category:   ${alert.detection?.category}`);
    console.log(`Confidence: ${alert.detection?.confidence}`);
    console.log(`Method:     ${alert.detection?.method}`);
    console.log(`LLM model:  ${alert.detection?.llmModel || 'n/a'}`);
    console.log(`Summary:    ${alert.summary}`);
    console.log(`Created:    ${alert.createdAt}`);
  }
  console.log('────────────────────────────────────────────────────\n');
  console.log('✓ End-to-end pipeline test PASSED.');
}

main().catch((err) => {
  console.error('Test script crashed:', err);
  process.exit(1);
});
