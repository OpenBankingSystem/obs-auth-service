ALTER TABLE auth.audit_records ADD COLUMN actor_employee_id uuid;
CREATE TABLE auth.identity_administration_requests (
    caller_id varchar(512) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    response bytea NOT NULL,
    user_id uuid NOT NULL REFERENCES auth.identities(user_id),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (caller_id, idempotency_key)
);

-- Pending MFA cannot survive a bank block/unblock security-version change.
ALTER TABLE auth.authentication_attempts ADD COLUMN identity_security_version bigint NOT NULL DEFAULT 0 CHECK (identity_security_version >= 0);
