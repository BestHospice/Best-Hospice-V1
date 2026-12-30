CREATE TABLE IF NOT EXISTS ad_landing_totals (
  day DATE NOT NULL,
  page TEXT NOT NULL,
  responses INTEGER NOT NULL,
  PRIMARY KEY (day, page)
);
