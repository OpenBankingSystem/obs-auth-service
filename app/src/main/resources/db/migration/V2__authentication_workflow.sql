ALTER TABLE auth.authentication_attempts ADD COLUMN assurance_policy varchar(128);
ALTER TABLE auth.authentication_attempts ADD COLUMN completed_session_id uuid REFERENCES auth.sessions(id);
ALTER TABLE auth.sessions ADD COLUMN assurance_policy varchar(128) NOT NULL DEFAULT 'customer-login-mfa-v1';

CREATE TABLE auth.authentication_rate_buckets (
    bucket_key bytea NOT NULL,
    bucket_start timestamptz NOT NULL,
    request_count integer NOT NULL CHECK (request_count > 0),
    PRIMARY KEY (bucket_key, bucket_start)
);
