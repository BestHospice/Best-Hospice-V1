ALTER TABLE "ProviderDashboardGrant" ADD COLUMN IF NOT EXISTS "staffPermissions" JSONB, ADD COLUMN IF NOT EXISTS "staffVersion" INTEGER NOT NULL DEFAULT 1;
ALTER TABLE "ProviderDashboardGrant" ADD COLUMN IF NOT EXISTS "primaryCandidate" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "ProviderUserProvider" ADD COLUMN IF NOT EXISTS "teamManager" BOOLEAN NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS "one_manager_per_office" ON "ProviderUserProvider" ("providerId") WHERE "teamManager" = true;
