-- Legacy last_seen_at included server-generated heartbeats, so it cannot
-- establish when a device actually synced or used the gateway.
ALTER TABLE devices ADD COLUMN last_sync_at INTEGER;
ALTER TABLE devices ADD COLUMN last_proxy_at INTEGER;
ALTER TABLE devices ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
UPDATE devices SET paused=1 WHERE last_seen_at IS NOT NULL AND online_until IS NULL AND revoked_at IS NULL;
