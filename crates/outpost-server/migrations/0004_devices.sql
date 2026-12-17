ALTER TABLE devices ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN platform TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN last_seen_at INTEGER;
ALTER TABLE devices ADD COLUMN online_until INTEGER;
ALTER TABLE devices ADD COLUMN token_digest BLOB CHECK(length(token_digest) = 32);
CREATE UNIQUE INDEX device_tokens ON devices(token_digest) WHERE token_digest IS NOT NULL;

ALTER TABLE console_settings ADD COLUMN sync_seconds INTEGER NOT NULL DEFAULT 15 CHECK(sync_seconds BETWEEN 5 AND 120);
ALTER TABLE console_settings ADD COLUMN enrollment_open INTEGER NOT NULL DEFAULT 1 CHECK(enrollment_open IN (0, 1));

CREATE TABLE device_pairings (
    code_digest BLOB PRIMARY KEY CHECK(length(code_digest)=32),
    token_digest BLOB NOT NULL UNIQUE CHECK(length(token_digest)=32),
    public_key BLOB NOT NULL UNIQUE CHECK(length(public_key)=32),
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX pairing_expiry ON device_pairings(expires_at);

CREATE TRIGGER revoke_disabled_devices AFTER UPDATE OF disabled_at ON users
WHEN NEW.disabled_at IS NOT NULL
BEGIN
    UPDATE devices SET revoked_at=max(registered_at,unixepoch()), token_digest=NULL, online_until=NULL
    WHERE user_id=NEW.id AND revoked_at IS NULL;
END;

-- One optional gateway identity per deployment. Only public metadata is stored.
ALTER TABLE console_settings ADD COLUMN gateway_endpoint TEXT NOT NULL DEFAULT '';
ALTER TABLE console_settings ADD COLUMN gateway_public_key TEXT NOT NULL DEFAULT '';
