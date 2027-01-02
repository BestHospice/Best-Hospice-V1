CREATE TABLE IF NOT EXISTS "AdminMfa" (
  "userId" TEXT PRIMARY KEY,
  "challengeHash" TEXT UNIQUE,
  state JSONB NOT NULL DEFAULT '{}'
);
