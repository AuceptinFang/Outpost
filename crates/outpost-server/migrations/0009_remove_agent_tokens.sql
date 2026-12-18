-- Retire delegated credentials without signing out browsers or unpairing devices.
DROP TRIGGER expire_disabled_sessions;
DROP TABLE agent_tokens;

CREATE TRIGGER expire_disabled_sessions AFTER UPDATE OF disabled_at ON users
WHEN NEW.disabled_at IS NOT NULL
BEGIN
    DELETE FROM console_sessions WHERE user_id = NEW.id;
END;
