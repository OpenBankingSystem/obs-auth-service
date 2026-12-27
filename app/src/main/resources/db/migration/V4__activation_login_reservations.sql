CREATE TABLE auth.activation_login_reservations (
    normalized_value varchar(255) PRIMARY KEY,
    user_id uuid NOT NULL UNIQUE REFERENCES auth.identities(user_id),
    created_at timestamptz NOT NULL
);
