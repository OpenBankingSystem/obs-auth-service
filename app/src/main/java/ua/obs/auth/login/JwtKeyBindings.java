package ua.obs.auth.login;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class JwtKeyBindings {
    private final JdbcClient jdbc;

    public JwtKeyBindings(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** All replicas must agree on the meaning of a kid, even across non-overlapping deployments. */
    @Transactional
    public void register(String issuer, JWKSet keys) {
        for (var key : keys.getKeys()) {
            String thumbprint;
            try {
                thumbprint = key.computeThumbprint("SHA-256").toString();
            } catch (JOSEException ex) {
                throw new IllegalStateException("Cannot compute JWT public key thumbprint", ex);
            }
            String kid = key.getKeyID();
            String algorithm = key.getAlgorithm().getName();
            int inserted = jdbc.sql("""
                    INSERT INTO auth.jwt_key_bindings (issuer, kid, algorithm, jwk_sha256)
                    VALUES (:issuer, :kid, :algorithm, :thumbprint)
                    ON CONFLICT (issuer, kid) DO NOTHING
                    """).param("issuer", issuer).param("kid", kid)
                    .param("algorithm", algorithm).param("thumbprint", thumbprint).update();
            if (inserted == 0 && !jdbc.sql("""
                    SELECT algorithm = :algorithm AND jwk_sha256 = :thumbprint
                    FROM auth.jwt_key_bindings WHERE issuer = :issuer AND kid = :kid
                    """).param("issuer", issuer).param("kid", kid)
                    .param("algorithm", algorithm).param("thumbprint", thumbprint).query(Boolean.class).single()) {
                throw new IllegalStateException("JWT kid is already bound to a different key or algorithm");
            }
        }
    }
}
