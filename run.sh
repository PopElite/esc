#!/usr/bin/env bash
# ESC — full stack bring-up + pipeline smoke test
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -f backend/.env ]; then
  echo "[SETUP] No backend/.env found, copying from .env.example"
  cp backend/.env.example backend/.env
  echo "[SETUP] Edit backend/.env with your real secrets/API keys before production use."
fi

echo "[SETUP] Building and starting full stack (postgres, redis, migrate, worker, backend, frontend, nginx)..."
docker-compose up -d --build postgres redis
echo "[SETUP] Waiting for postgres/redis healthchecks..."
sleep 5

docker-compose up --build migrate
echo "[SETUP] Migration + seed complete."

docker-compose up -d --build worker backend

echo "[SETUP] Waiting for backend to become healthy..."
for i in $(seq 1 30); do
  if curl -sf http://localhost:3001/api/v1/health > /dev/null 2>&1; then
    echo "[SETUP] Backend is up."
    break
  fi
  sleep 1
done

echo ""
echo "[TEST] Running end-to-end pipeline test..."
docker-compose exec -T backend node scripts/test-ingestion.js || node backend/scripts/test-ingestion.js

echo ""
echo "[DONE] Stack running. Logs:"
echo "  docker-compose logs -f worker     # pipeline execution logs"
echo "  docker-compose logs -f backend    # API logs"
echo ""
echo "Login:    admin@esc.local / Demo@SecurePass123!"
echo "API:      http://localhost:3001/api/v1/health"
