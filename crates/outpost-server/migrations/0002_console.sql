-- One local policy. Keep the absolute 24 h limit in applications as well.
CREATE TABLE console_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    max_hours INTEGER NOT NULL CHECK (max_hours BETWEEN 1 AND 24),
    default_hours INTEGER NOT NULL CHECK (default_hours BETWEEN 1 AND max_hours),
    audit_minutes INTEGER NOT NULL CHECK (audit_minutes BETWEEN 1 AND 1440),
    revision INTEGER NOT NULL DEFAULT 1,
    sync_seconds INTEGER NOT NULL DEFAULT 15 CHECK(sync_seconds BETWEEN 5 AND 120),
    enrollment_open INTEGER NOT NULL DEFAULT 1 CHECK(enrollment_open IN (0, 1)),
    -- One optional gateway identity per deployment. Only public metadata is stored.
    gateway_endpoint TEXT NOT NULL DEFAULT '',
    gateway_public_key TEXT NOT NULL DEFAULT ''
) STRICT;
INSERT INTO console_settings (id, max_hours, default_hours, audit_minutes) VALUES (1, 24, 24, 20);

-- Control-plane actions are distinct from network flow records.
CREATE TABLE console_events (
    id INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL DEFAULT (unixepoch()),
    action TEXT NOT NULL,
    object_id INTEGER NOT NULL,
    actor_id INTEGER NOT NULL REFERENCES users(id)
) STRICT;

-- Flow audit and delivery to external sinks.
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
