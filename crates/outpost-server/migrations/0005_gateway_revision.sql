-- Optimistic concurrency for console settings and device configuration are independent.
ALTER TABLE console_settings ADD COLUMN gateway_revision INTEGER NOT NULL DEFAULT 1;
UPDATE console_settings SET gateway_revision=revision;

CREATE TRIGGER gateway_changed AFTER UPDATE OF gateway_endpoint,gateway_public_key ON console_settings
WHEN NEW.gateway_endpoint IS NOT OLD.gateway_endpoint OR NEW.gateway_public_key IS NOT OLD.gateway_public_key
BEGIN
    UPDATE console_settings SET gateway_revision=NEW.gateway_revision+1 WHERE id=NEW.id;
END;
