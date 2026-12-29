-- The legacy Off button was an explicit manual stop, independent of Stripe.
-- Carry it into Notifications once, before removing billing from all routing.
-- Preserve existing opt-outs, billing records, job settings and internal roles.
UPDATE "Provider"
SET "receiveClientLeads" = FALSE
WHERE lower(trim("billingMode")) = 'off' AND "receiveClientLeads" = TRUE;
