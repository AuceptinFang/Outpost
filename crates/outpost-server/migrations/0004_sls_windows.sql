-- Counters accumulated while SLS is enabled, separate from local totals and
-- from immutable outbox entries that may already have reached the receiver.
CREATE TABLE audit_sls_pending (
    flow_id INTEGER PRIMARY KEY REFERENCES audit_flows(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL,
    due_at INTEGER NOT NULL,
    packets INTEGER NOT NULL,
    bytes INTEGER NOT NULL
) STRICT;
CREATE INDEX audit_sls_due ON audit_sls_pending(due_at, flow_id);
