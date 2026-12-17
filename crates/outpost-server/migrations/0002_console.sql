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
