CREATE TABLE IF NOT EXISTS "QualityTask" (
  "id" TEXT PRIMARY KEY,
  "providerId" TEXT NOT NULL REFERENCES "Provider"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  "createdBy" TEXT NOT NULL,
  "code" TEXT NOT NULL,
  "snapshot" JSONB NOT NULL,
  "due" TEXT NOT NULL,
  "recipient" TEXT,
  "delivery" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'planned',
  "progress" JSONB NOT NULL,
  "version" INTEGER NOT NULL DEFAULT 0,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "QualityTask_providerId_createdAt_idx" ON "QualityTask"("providerId","createdAt");
CREATE UNIQUE INDEX IF NOT EXISTS "QualityTask_active" ON "QualityTask"("providerId","code") WHERE "status" <> 'completed';

CREATE TABLE IF NOT EXISTS "QualityWatch" (
  "providerId" TEXT NOT NULL REFERENCES "Provider"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  "ccn" TEXT NOT NULL,
  PRIMARY KEY ("providerId","ccn")
);
