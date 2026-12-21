-- Historical records remain unclassified. No advertising identifiers or contact fields.
ALTER TABLE "WaitlistRequest"
  ADD COLUMN IF NOT EXISTS "firstChannel" TEXT,
  ADD COLUMN IF NOT EXISTS "lastChannel" TEXT,
  ADD COLUMN IF NOT EXISTS "firstLandingPage" TEXT;
