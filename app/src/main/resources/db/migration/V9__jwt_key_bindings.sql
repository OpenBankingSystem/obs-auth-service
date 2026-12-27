-- Historical public metadata only. Retiring a key never releases its issuer/kid.
CREATE TABLE auth.jwt_key_bindings (
    issuer varchar(512) NOT NULL CHECK (issuer <> ''),
    kid varchar(128) NOT NULL CHECK (kid <> ''),
    algorithm varchar(32) NOT NULL CHECK (algorithm <> ''),
    jwk_sha256 varchar(43) NOT NULL CHECK (length(jwk_sha256) = 43),
    registered_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, kid)
);
