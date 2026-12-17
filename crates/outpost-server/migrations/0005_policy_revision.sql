-- Paired with console_settings.revision in the device sync snapshot. Count
-- changes even when several submissions and revocations share a timestamp.
ALTER TABLE users ADD COLUMN policy_revision INTEGER NOT NULL DEFAULT 0;

CREATE TRIGGER policy_submitted AFTER INSERT ON applications
BEGIN
    UPDATE users SET policy_revision=policy_revision+1 WHERE id=NEW.user_id;
END;

CREATE TRIGGER policy_revoked AFTER UPDATE OF invalidated_at ON applications
WHEN NEW.invalidated_at IS NOT OLD.invalidated_at
BEGIN
    UPDATE users SET policy_revision=policy_revision+1 WHERE id=NEW.user_id;
END;
