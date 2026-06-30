-- ESC Database Initialization
-- Runs once on first postgres container start

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Row-level security will be enabled per-table via Prisma migrations
-- This script seeds built-in detection rules

-- Create function for updated_at auto-update
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
  NEW."updatedAt" = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Performance indexes (beyond Prisma schema definitions)
-- These are created after Prisma migrate runs

-- Audit log partition (optional, for high-volume)
-- ALTER TABLE "AuditLog" PARTITION BY RANGE ("createdAt");
