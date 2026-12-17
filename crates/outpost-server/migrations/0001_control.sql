-- Unix timestamps are UTC seconds. Identity is scoped to the issuer.
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    disabled_at INTEGER,
    UNIQUE (issuer, subject)
) STRICT;

CREATE TABLE devices (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    public_key BLOB NOT NULL UNIQUE CHECK(length(public_key) = 32),
    registered_at INTEGER NOT NULL,
    revoked_at INTEGER CHECK(revoked_at >= registered_at)
) STRICT;
CREATE INDEX devices_by_user ON devices(user_id);

CREATE TABLE applications (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL CHECK(length(trim(reason, char(9,10,11,12,13,32))) > 0),
    agreement_version TEXT NOT NULL CHECK(length(trim(agreement_version)) > 0),
    accepted_at INTEGER NOT NULL,
    submitted_at INTEGER NOT NULL CHECK(submitted_at >= accepted_at),
    expires_at INTEGER NOT NULL CHECK(expires_at > submitted_at AND expires_at <= submitted_at + 86400),
    invalidated_at INTEGER CHECK(invalidated_at >= submitted_at)
) STRICT;
CREATE INDEX applications_by_user ON applications(user_id, submitted_at DESC, id DESC);
CREATE INDEX applications_by_expiry ON applications(expires_at) WHERE invalidated_at IS NULL;

-- Keep the original submissions even when their target ranges overlap.
-- Both families share one 16-byte encoding: IPv6 as is, IPv4 as ::ffff:a.b.c.d,
-- with prefixes counted in that space (an IPv4 /24 is 120). `network` and `last`
-- bound the block, so a byte-wise BETWEEN finds every block covering an address.
CREATE TABLE application_targets (
    application_id INTEGER NOT NULL REFERENCES applications(id),
    network BLOB NOT NULL CHECK(length(network) = 16),
    last BLOB NOT NULL CHECK(length(last) = 16 AND last >= network),
    prefix INTEGER NOT NULL CHECK(prefix BETWEEN 64 AND 128),
    PRIMARY KEY(application_id, network, prefix)
) STRICT, WITHOUT ROWID;

-- Addresses each submitted host name resolved to. Their single-address blocks
-- are also in application_targets, which alone decides access.
CREATE TABLE application_hosts (
    application_id INTEGER NOT NULL REFERENCES applications(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 253),
    address BLOB NOT NULL CHECK(length(address) = 16),
    PRIMARY KEY(application_id, name, address)
) STRICT, WITHOUT ROWID;
