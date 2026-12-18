-- A database used with SSO must never silently fall back to local admin.
CREATE TABLE auth_mode (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL
) STRICT;

CREATE TABLE console_sessions (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX sessions_by_user ON console_sessions(user_id);
CREATE INDEX sessions_by_expiry ON console_sessions(expires_at);

CREATE TRIGGER expire_disabled_sessions AFTER UPDATE OF disabled_at ON users
WHEN NEW.disabled_at IS NOT NULL
BEGIN
    DELETE FROM console_sessions WHERE user_id = NEW.id;
END;

CREATE TRIGGER revoke_disabled_devices AFTER UPDATE OF disabled_at ON users
WHEN NEW.disabled_at IS NOT NULL
BEGIN
    UPDATE devices SET revoked_at=max(registered_at,unixepoch()), token_digest=NULL, online_until=NULL
    WHERE user_id=NEW.id AND revoked_at IS NULL;
END;
