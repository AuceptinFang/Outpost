-- Each delivery is independent. A timeout after a remote commit may cause a retry.
CREATE TABLE audit_outbox (
    id INTEGER PRIMARY KEY,
    sink TEXT NOT NULL CHECK(sink IN ('webhook','sls')),
    event_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL DEFAULT (unixepoch()),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    last_error TEXT,
    UNIQUE (sink,event_id)
) STRICT;
CREATE INDEX audit_due ON audit_outbox(sink,next_at,id);
CREATE INDEX audit_outbox_time ON audit_outbox(created_at);
CREATE TABLE audit_batches (
    id TEXT PRIMARY KEY,
    received_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX audit_batch_time ON audit_batches(received_at);
CREATE TABLE audit_flows (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    dest_ip TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('allow','deny')),
    packets INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE(window_start,window_seconds,user_id,dest_ip,action)
) STRICT;
CREATE INDEX audit_flow_time ON audit_flows(updated_at,id);
CREATE TABLE audit_status (
    id INTEGER PRIMARY KEY CHECK(id=1),
    gateway_seen INTEGER,
    dropped_packets INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO audit_status(id) VALUES (1);
