-- Events for the anti-fraud service, written in the same transaction as the change they describe and delivered
-- at least once by RiskEventDispatcher. The payload is the anti-fraud request itself, keyed by this row's id, so a
-- redelivery is recognised as a duplicate. It names users, attempts and decisions; it never holds credentials.
CREATE TABLE auth.risk_event_outbox (
    id uuid PRIMARY KEY,
    kind varchar(32) NOT NULL CHECK (kind IN ('AUTHENTICATION_OUTCOME', 'SECURITY_EVENT')),
    payload bytea NOT NULL,
    created_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL,
    delivered_at timestamptz,
    failed_at timestamptz,
    last_error varchar(64),
    CHECK (delivered_at IS NULL OR failed_at IS NULL)
);
CREATE INDEX risk_event_outbox_due_idx ON auth.risk_event_outbox (next_attempt_at) WHERE delivered_at IS NULL AND failed_at IS NULL;
