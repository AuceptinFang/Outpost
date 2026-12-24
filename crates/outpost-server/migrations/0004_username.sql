-- Display username from OIDC claims; not unique and may change between logins.
ALTER TABLE users ADD COLUMN username TEXT;
