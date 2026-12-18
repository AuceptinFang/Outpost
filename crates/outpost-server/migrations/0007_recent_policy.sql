-- Bound the gateway's one-second policy refresh to the maximum 24 h grant period.
CREATE INDEX applications_by_submission ON applications(submitted_at);
