-- Can run before the portal deploy. No change to existing account credentials.
CREATE TABLE IF NOT EXISTS "ProviderMfa" (
  "userId" TEXT PRIMARY KEY REFERENCES "ProviderUser"(id) ON DELETE CASCADE ON UPDATE CASCADE,
  "challengeHash" TEXT UNIQUE,
  state JSONB NOT NULL DEFAULT '{}'
);
