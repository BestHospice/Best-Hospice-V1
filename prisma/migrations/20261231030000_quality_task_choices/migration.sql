ALTER TABLE "QualityTask" ADD COLUMN IF NOT EXISTS "taskKey" TEXT NOT NULL DEFAULT 'base';
CREATE UNIQUE INDEX IF NOT EXISTS "QualityTask_active_choice" ON "QualityTask"("providerId","code","taskKey") WHERE "status" <> 'completed';
DROP INDEX IF EXISTS "QualityTask_active";
