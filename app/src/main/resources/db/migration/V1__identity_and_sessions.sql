CREATE TABLE auth.identities (
    user_id uuid PRIMARY KEY,
    source_system varchar(255) NOT NULL,
    source_subject_id varchar(255) NOT NULL,
    status varchar(32) NOT NULL CHECK (status IN ('PENDING_ACTIVATION', 'ACTIVE', 'BLOCKED', 'CLOSED')),
    security_version bigint NOT NULL DEFAULT 0 CHECK (security_version >= 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE (source_system, source_subject_id)
);

CREATE TABLE auth.provisioning_requests (
    caller_id varchar(512) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    source_system varchar(255) NOT NULL,
    source_subject_id varchar(255) NOT NULL,
    user_id uuid NOT NULL REFERENCES auth.identities(user_id),
    result_status varchar(32) NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (caller_id, idempotency_key)
);

CREATE TABLE auth.login_identifiers (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.identities(user_id),
    type varchar(32) NOT NULL,
    normalized_value varchar(255) NOT NULL,
    verified_at timestamptz,
    UNIQUE (type, normalized_value)
);
CREATE INDEX login_identifiers_user_idx ON auth.login_identifiers(user_id);

CREATE TABLE auth.password_credentials (
    user_id uuid PRIMARY KEY REFERENCES auth.identities(user_id),
    password_hash varchar(512) NOT NULL,
    changed_at timestamptz NOT NULL,
    must_change boolean NOT NULL DEFAULT true
);

CREATE TABLE auth.authentication_attempts (
    id uuid PRIMARY KEY,
    user_id uuid REFERENCES auth.identities(user_id),
    state varchar(32) NOT NULL CHECK (state IN ('PENDING_RISK', 'PENDING_MFA', 'COMPLETED', 'REJECTED', 'EXPIRED')),
    expires_at timestamptz NOT NULL,
    challenge_id uuid,
    risk_decision_id uuid,
    version bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL
);
CREATE INDEX authentication_attempts_expiry_idx ON auth.authentication_attempts(expires_at);

CREATE TABLE auth.sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.identities(user_id),
    status varchar(16) NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
    security_version bigint NOT NULL,
    authenticated_at timestamptz NOT NULL,
    mfa_verified_at timestamptz,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    version bigint NOT NULL DEFAULT 0,
    CHECK (idle_expires_at <= absolute_expires_at),
    CHECK (authenticated_at < absolute_expires_at),
    CHECK ((status = 'ACTIVE' AND revoked_at IS NULL) OR (status = 'REVOKED' AND revoked_at IS NOT NULL))
);
CREATE INDEX sessions_user_idx ON auth.sessions(user_id);

CREATE TABLE auth.refresh_tokens (
    id uuid PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES auth.sessions(id),
    family_id uuid NOT NULL,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    successor_id uuid REFERENCES auth.refresh_tokens(id),
    created_at timestamptz NOT NULL
);
CREATE INDEX refresh_tokens_session_idx ON auth.refresh_tokens(session_id);
CREATE INDEX refresh_tokens_family_idx ON auth.refresh_tokens(family_id);

CREATE TABLE auth.audit_records (
    event_id uuid PRIMARY KEY,
    actor_id varchar(512) NOT NULL,
    subject_id uuid NOT NULL REFERENCES auth.identities(user_id),
    action varchar(64) NOT NULL,
    result varchar(32) NOT NULL,
    occurred_at timestamptz NOT NULL
);
CREATE INDEX audit_records_subject_time_idx ON auth.audit_records(subject_id, occurred_at);
