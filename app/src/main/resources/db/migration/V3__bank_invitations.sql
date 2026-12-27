CREATE TABLE auth.activation_grants (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.identities(user_id),
    login_identifier varchar(255) NOT NULL,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    encrypted_secret varchar(512) NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX activation_grants_user_idx ON auth.activation_grants(user_id);

CREATE TABLE auth.activation_requests (
    caller_id varchar(512) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    user_id uuid NOT NULL REFERENCES auth.identities(user_id),
    login_identifier varchar(255) NOT NULL,
    grant_id uuid NOT NULL REFERENCES auth.activation_grants(id),
    PRIMARY KEY (caller_id, idempotency_key)
);
