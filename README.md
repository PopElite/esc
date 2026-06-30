# ESC — Elite Security Copilot

> Production-ready SaaS security platform: log anomaly detection, multi-LLM threat analysis, sandboxed attack simulation, and human-approved mitigation workflows.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                          INGESTION LAYER                            │
│  Nginx webhooks / CSV upload / Syslog / Cloud audit APIs            │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                       EVENT PIPELINE (Redis Bull)                   │
│  Dedup → Normalize → Fingerprint → Queue → Priority routing         │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
       ┌─────────────────┐    ┌─────────────────────┐
       │  DETECTION      │    │  LLM ANALYSIS       │
       │  ENGINE         │    │  ORCHESTRATOR       │
       │                 │    │                     │
       │  ► Rule-based   │    │  1. Claude Sonnet   │
       │  ► Statistical  │    │  2. GPT-4o Mini     │
       │  ► Signature    │    │  3. Ollama (local)  │
       │  ► Heuristic    │    │                     │
       │                 │    │  Auto-failover      │
       │  6 built-in     │    │  Strict JSON output │
       │  rule classes   │    │  Confidence score   │
       └────────┬────────┘    └──────────┬──────────┘
                │                        │
                └──────────┬─────────────┘
                           ▼
              ┌─────────────────────────┐
              │      ALERT ENGINE       │
              │  Risk scoring · SLA     │
              │  Webhook · Email notify │
              │  RBAC-scoped visibility │
              └────────────┬────────────┘
                           │
              ┌────────────┴────────────┐
              ▼                         ▼
  ┌───────────────────┐    ┌────────────────────────┐
  │  MITIGATION       │    │  SANDBOX ENGINE        │
  │  PLANNER (LLM)    │    │                        │
  │                   │    │  ⚠ SYNTHETIC ONLY      │
  │  Immediate steps  │    │  No real network I/O   │
  │  Short-term plan  │    │  Memory-isolated sim   │
  │  Long-term fixes  │    │  8 attack vectors      │
  │                   │    │  Detection rate report │
  │  requiresApproval │    │                        │
  │  = true ALWAYS    │    │                        │
  └───────────────────┘    └────────────────────────┘
              │
              ▼
  ┌────────────────────────────────────────────────┐
  │           POSTGRESQL (Prisma ORM)              │
  │  Organizations · Users · LogEvents             │
  │  Detections · Alerts · AuditLogs               │
  │  DetectionRules · SandboxSimulations           │
  └────────────────────────────────────────────────┘
```

## Module Map

```
esc/
├── backend/
│   ├── src/
│   │   ├── index.ts                    # API entry: Express + middleware, connects DB
│   │   ├── worker.ts                   # Bull worker process: full 7-step pipeline
│   │   ├── routes.ts                   # All API routes (real Prisma reads/writes)
│   │   ├── modules/
│   │   │   ├── auth/
│   │   │   │   └── auth.service.ts     # JWT, RBAC, password hashing
│   │   │   ├── detection/
│   │   │   │   ├── detection.engine.ts # 6 rule classes, in-memory context
│   │   │   │   └── llm.orchestrator.ts # Claude→GPT→Ollama failover chain
│   │   │   ├── sandbox/
│   │   │   │   └── sandbox.engine.ts   # Synthetic attack simulation (safe)
│   │   │   ├── queue/
│   │   │   │   └── log-ingest.queue.ts # Bull queue producer (Redis-backed)
│   │   │   └── db/
│   │   │       └── prisma.client.ts    # PrismaClient singleton, connect w/ retry
│   │   ├── core/
│   │   │   └── middleware/
│   │   │       └── security.middleware.ts # Helmet, rate limit, CORS, audit
│   │   └── shared/
│   │       ├── types/index.ts          # Shared TypeScript interfaces
│   │       └── utils/
│   │           ├── logger.ts           # Winston structured logging
│   │           └── crypto.ts           # AES-256-GCM, HMAC, fingerprint
│   ├── prisma/
│   │   ├── schema.prisma               # Full DB schema (8 models, RBAC)
│   │   └── seed.ts                     # Seeds demo org/user/log source
│   ├── scripts/
│   │   └── test-ingestion.js           # End-to-end pipeline smoke test
│   ├── Dockerfile                      # Multi-stage, non-root user, runs prisma generate
│   └── .env.example
├── frontend/
│   └── src/                            # React dashboard (see below)
├── docker-compose.yml                  # Full stack: PG + Redis + API + FE + Nginx
└── scripts/db/init.sql                 # DB init + extensions
```

## Security Design Principles

### Authentication
- JWT (HS256) with 15-minute expiry + refresh token (7d)
- JWT ID (`jti`) field for token revocation
- bcrypt cost factor 14 (deliberately slow)
- Constant-time password comparison (prevents timing attacks)
- Progressive delay on failed login (anti-brute-force)
- Account lockout with exponential backoff

### RBAC (4 roles)
| Role | Can do |
|------|--------|
| `SUPER_ADMIN` | Everything |
| `SECURITY_ADMIN` | All security ops, user read |
| `ANALYST` | Read alerts, propose mitigations, review detections |
| `READ_ONLY` | Read-only access to alerts/detections/logs |
| `SERVICE_ACCOUNT` | Log ingestion only (API keys) |

### Data Protection
- AES-256-GCM encryption for secrets at rest (MFA secrets, webhook URLs)
- SHA-256 fingerprinting for log deduplication
- HMAC-SHA256 webhook signature verification
- All sensitive fields redacted in logs (`[REDACTED]`)
- PostgreSQL `sslmode=require` in production

### Defense in Depth (API)
- `helmet` with strict CSP
- `cors` allowlist (not wildcard)
- Tiered rate limiting (global 100/15min, auth 10/15min, ingest 10k/min)
- `express-validator` input validation via Zod
- Null byte injection blocking
- Request size limits (10MB)
- Non-root Docker user + `cap_drop: ALL` + `no-new-privileges`
- Internal Docker network (DB/Redis never exposed)

### Sandbox Safety
The sandbox engine is pure simulation:
- No `child_process` execution
- No `net.Socket` or `http.request` to external hosts
- No file system writes
- All "attack" events are generated in memory
- `SANDBOX_MODE=true` env var required as explicit gate
- Every result includes `sandboxConfirmation` token

### Mitigation Safety
- `automated: false` is hardcoded on all `MitigationAction` objects
- `requiresApproval: true` is enforced in LLM prompt and response schema
- LLM is instructed: "NEVER suggest automated destructive actions"
- All plans require human review before any step is executed

## API Endpoints

```
GET  /api/v1/health                     # Public health check
GET  /api/v1/health/detailed            # Auth required: SECURITY_ADMIN
POST /api/v1/auth/login                 # Login → JWT
POST /api/v1/auth/logout                # Revoke session
POST /api/v1/logs/ingest                # Bulk log ingestion (API key or JWT)
GET  /api/v1/alerts                     # List alerts (org-scoped)
POST /api/v1/alerts/:id/acknowledge     # Acknowledge alert
POST /api/v1/analysis/event             # LLM analyze a log event
POST /api/v1/analysis/mitigation        # Generate mitigation plan
POST /api/v1/sandbox/simulate           # Run sandbox simulation
GET  /api/v1/dashboard/stats            # Dashboard KPIs
GET  /api/v1/audit                      # Audit log (SECURITY_ADMIN)
```

## Detection Rules

| ID | Name | Method | Risk |
|----|------|--------|------|
| BF-001 | Brute Force Login | Threshold/window | HIGH |
| INJ-001 | SQL Injection | Regex signature | CRITICAL |
| PT-001 | Path Traversal | Regex signature | HIGH |
| RA-001 | Rate Abuse / DDoS | Statistical | HIGH |
| PE-001 | Privilege Escalation | Rule-based | CRITICAL |
| GEO-001 | Impossible Travel | Statistical | HIGH |

## Quick Start (full working pipeline)

```bash
# 1. Configure secrets
cp backend/.env.example backend/.env
# Edit backend/.env — at minimum set JWT_SECRET, JWT_REFRESH_SECRET, ENCRYPTION_KEY
# (ANTHROPIC_API_KEY / OPENAI_API_KEY optional — pipeline runs without them,
#  LLM analysis step will just be skipped/fallback)

# 2. One-shot bring-up + smoke test
./run.sh

# ── OR manually ──

docker-compose up -d postgres redis
docker-compose up migrate              # runs prisma migrate deploy + db seed
docker-compose up -d worker backend frontend nginx

# 3. Run the end-to-end pipeline test
docker-compose exec backend node scripts/test-ingestion.js
```

The test script logs in as the seeded demo admin, POSTs a batch of log events
(15 brute-force login failures from one IP, one SQL injection payload, one
path traversal payload, one clean event) to `/api/v1/logs/ingest`, then polls
`/api/v1/alerts` until the worker has produced real alert rows in PostgreSQL,
and prints them.

Watch the pipeline execute live:

```bash
docker-compose logs -f worker
```

You'll see output like:

```
[PIPELINE] ─────────────────────────────────────────────
[PIPELINE] job=3 requestId=a1b2c3d4
[PIPELINE] STEP 1/7  -> normalizing event
[PIPELINE] STEP 2/7  -> persisting LogEvent (fingerprint=9f8e7d6c5b4a...)
[PIPELINE] STEP 3/7  -> running detection engine
[PIPELINE] STEP 4/7  -> detection fired: category=BRUTE_FORCE risk=HIGH confidence=0.85 method=RULE_BASED
[PIPELINE] STEP 5/7  -> calling LLM orchestrator (Claude -> GPT -> Ollama)
[PIPELINE] STEP 5/7  -> LLM analysis complete: provider=claude riskLevel=HIGH confidence=0.91
[PIPELINE] STEP 6/7  -> persisting Detection + Alert rows
[PIPELINE] STEP 7/7  -> alert persisted: id=7f3a... status=OPEN
[PIPELINE] DONE (alert created) in 842ms
[PIPELINE] ─────────────────────────────────────────────
```

### Manual API walkthrough

```bash
# Login (seeded demo admin)
TOKEN=$(curl -s -X POST http://localhost:3001/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@esc.local","password":"Demo@SecurePass123!"}' \
  | jq -r .data.accessToken)

# Ingest a malicious event
curl -s -X POST http://localhost:3001/api/v1/logs/ingest \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "sourceId": "00000000-0000-0000-0000-000000000002",
    "analyzeWithLLM": true,
    "events": [{
      "timestamp": "'"$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"'",
      "rawPayload": {"msg": "test"},
      "ipAddress": "203.0.113.99",
      "endpoint": "/api/users?id=1%27%20OR%20%271%27=%271",
      "method": "GET",
      "statusCode": 400,
      "userAgent": "sqlmap/1.7"
    }]
  }'
# -> 202 Accepted, returns jobIds. Worker picks it up async.

# Poll alerts (real rows from PostgreSQL)
curl -s http://localhost:3001/api/v1/alerts -H "Authorization: Bearer $TOKEN" | jq
```

### What's actually wired (no pseudo-code, no mocks)

| Component | Reality |
|---|---|
| `POST /logs/ingest` | Validates input, persists nothing itself — pushes one Bull job per event onto `esc-log-ingest` queue (Redis-backed) |
| `worker.ts` | Standalone Node process, `queue.process()` consumer, runs the **full 7-step pipeline** synchronously per job |
| `detection.engine.ts` | Real in-memory stateful rule engine (IP/user/endpoint history maps), runs against every event |
| `llm.orchestrator.ts` | Real HTTP calls to Anthropic/OpenAI/Ollama with try/catch failover chain; gracefully degrades to a safe fallback object if all 3 fail or no keys are set |
| `prisma.client.ts` | Real `PrismaClient` singleton, connects on backend AND worker startup with retry/backoff |
| `LogEvent` / `Detection` / `Alert` / `AuditLog` rows | Actually written to PostgreSQL by the worker, in that order, per event |
| `GET /alerts` | Real `prisma.alert.findMany()` scoped to the caller's `organizationId`, with `include: { detection: ... }` |
| `prisma/seed.ts` | Creates a real Organization, a SECURITY_ADMIN User (bcrypt-hashed password), and a default LogSource so the demo is immediately usable |

## Production Checklist

- [ ] Rotate ALL secrets in `.env` (JWT_SECRET, ENCRYPTION_KEY, etc.)
- [ ] Enable PostgreSQL SSL (`sslmode=require`)
- [ ] Set `CORS_ORIGINS` to your actual domain
- [ ] Configure SMTP for alert notifications
- [ ] Set up TLS in Nginx (`./nginx/ssl/`)
- [ ] Enable log retention policy (default: 365 days)
- [ ] Configure Redis persistence and password
- [ ] Review and tune detection thresholds for your traffic baseline
- [ ] Set up external monitoring (uptime, error rate alerts)
- [ ] Enable MFA for all `SECURITY_ADMIN` and `SUPER_ADMIN` accounts

---

*ESC is an analysis and alerting platform. It never executes mitigations automatically. All recommended actions require explicit human approval.*
