package ua.obs.auth.login;

import ua.obs.auth.audit.AuditContext;
import ua.obs.auth.audit.AuditTrail;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import ua.obs.auth.domain.UuidV7Generator;
import ua.obs.auth.network.ClientIpResolver;
import ua.obs.auth.persistence.SessionStore;

@Repository
public class LoginStore {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }
    private final JdbcClient jdbc;
    private final Clock clock;
    private final UuidV7Generator ids;
    private final SessionStore sessions;

    public LoginStore(JdbcClient jdbc, Clock clock, UuidV7Generator ids, SessionStore sessions) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.ids = ids;
        this.sessions = sessions;
    }

    public record Credential(UUID userId, String identityStatus, String hash, boolean mustChange) {
        @Override public String toString() { return "Credential[secret=REDACTED]"; }
    }

    public record Attempt(UUID id, UUID userId, String state, Instant expiresAt, UUID challengeId, String policy, long identitySecurityVersion,
            UUID riskDecisionId) { }

    public Optional<Credential> credential(String normalizedLogin) {
        return jdbc.sql("""
                SELECT i.user_id, i.status, p.password_hash, p.must_change
                FROM auth.login_identifiers l JOIN auth.identities i ON i.user_id = l.user_id
                JOIN auth.password_credentials p ON p.user_id = i.user_id
                WHERE l.type = 'LOGIN' AND l.normalized_value = :login AND l.verified_at IS NOT NULL
                """).param("login", normalizedLogin).query((rs, row) -> new Credential(rs.getObject("user_id", UUID.class),
                        rs.getString("status"), rs.getString("password_hash"), rs.getBoolean("must_change"))).optional();
    }

    @Transactional
    public boolean addressAllowed(String scope, String clientIp, int limit) {
        return rateAllowed(scope, ClientIpResolver.rateSubject(clientIp), limit);
    }

    @Transactional
    public boolean rateAllowed(String scope, String subject, int limit) {
        byte[] key;
        try {
            key = MessageDigest.getInstance("SHA-256").digest((scope + ":" + subject).getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
        // UPSERT is atomic across replicas; counts commit even on a denied request.
        int count = jdbc.sql("""
                INSERT INTO auth.authentication_rate_buckets(bucket_key, bucket_start, request_count)
                VALUES (:key, :bucket, 1)
                ON CONFLICT (bucket_key, bucket_start)
                DO UPDATE SET request_count = auth.authentication_rate_buckets.request_count + 1
                RETURNING request_count
                """).param("key", key).param("bucket", Timestamp.from(clock.instant().truncatedTo(ChronoUnit.MINUTES)))
                .query(Integer.class).single();
        return count <= limit;
    }

    @Transactional
    public Attempt createAttempt(UUID userId, Instant expiresAt) {
        UUID id = ids.nextId();
        long identityVersion = jdbc.sql("SELECT security_version FROM auth.identities WHERE user_id=:user AND status='ACTIVE'")
                .param("user", userId).query(Long.class).optional().orElseThrow(() -> new LoginRejected("INVALID_CREDENTIALS"));
        jdbc.sql("""
                INSERT INTO auth.authentication_attempts(id, user_id, state, expires_at, created_at, identity_security_version)
                VALUES (:id, :user, 'PENDING_RISK', :expires, :now, :identity_version)
                """).param("id", id).param("user", userId).param("expires", Timestamp.from(expiresAt))
                .param("now", Timestamp.from(clock.instant())).param("identity_version", identityVersion).update();
        auditTrail.success(AuditContext.customer(userId, null, null, null, "WEB"), "AUTHENTICATION_ATTEMPT_CREATED", "CREATE", "AUTHENTICATION_ATTEMPT", id.toString(), 1L);
        return new Attempt(id, userId, "PENDING_RISK", expiresAt, null, null, identityVersion, null);
    }

    @Transactional
    public void attachChallenge(UUID attemptId, UUID challengeId, String policy, UUID riskId, Instant expiresAt) {
        int changed = jdbc.sql("""
                UPDATE auth.authentication_attempts SET state = 'PENDING_MFA', challenge_id = :challenge,
                    assurance_policy = :policy, risk_decision_id = :risk, expires_at = LEAST(expires_at, :expires),
                    version = version + 1 WHERE id = :id AND state = 'PENDING_RISK' AND expires_at > :now
                """).param("challenge", challengeId).param("policy", policy).param("risk", riskId)
                .param("expires", Timestamp.from(expiresAt)).param("id", attemptId)
                .param("now", Timestamp.from(clock.instant())).update();
        if (changed != 1) throw new LoginRejected("ATTEMPT_NOT_ACTIVE");
        var user = findAttempt(attemptId, false).orElseThrow().userId();
        auditTrail.success(AuditContext.customer(user, null, null, null, "WEB"), "MFA_CHALLENGE_ATTACHED", "UPDATE", "AUTHENTICATION_ATTEMPT", attemptId.toString(), null);
    }

    public Attempt pendingAttempt(UUID id) {
        return findAttempt(id, false).filter(attempt -> "PENDING_MFA".equals(attempt.state())
                && clock.instant().isBefore(attempt.expiresAt())).orElseThrow(() -> new LoginRejected("ATTEMPT_NOT_ACTIVE"));
    }

    @Transactional
    public void rejectAttempt(UUID id) {
        int changed = jdbc.sql("""
                UPDATE auth.authentication_attempts SET state = 'REJECTED', version = version + 1
                WHERE id = :id AND state IN ('PENDING_RISK', 'PENDING_MFA')
                """).param("id", id).update();
        if (changed == 1) {
            var user = findAttempt(id, false).orElseThrow().userId();
            auditTrail.success(AuditContext.customer(user, null, null, null, "WEB"), "AUTHENTICATION_ATTEMPT_REJECTED", "UPDATE", "AUTHENTICATION_ATTEMPT", id.toString(), null);
        }
    }

    @Transactional
    public SessionStore.SessionGrant completeAttempt(UUID id, Instant verifiedAt, LoginProperties properties, String clientIp) {
        var attempt = findAttempt(id, true).orElseThrow(() -> new LoginRejected("ATTEMPT_NOT_ACTIVE"));
        if (!"PENDING_MFA".equals(attempt.state()) || !clock.instant().isBefore(attempt.expiresAt())) {
            throw new LoginRejected("ATTEMPT_NOT_ACTIVE");
        }
        // Lock identity before session creation and bind the pending proof to its original security version.
        // A block/unblock invalidates old MFA attempts without taking attempt locks in the bank transaction.
        var version = jdbc.sql("SELECT security_version FROM auth.identities WHERE user_id=:user AND status='ACTIVE' FOR UPDATE")
                .param("user", attempt.userId()).query(Long.class).optional();
        if (version.isEmpty() || version.get() != attempt.identitySecurityVersion()) throw new LoginRejected("ATTEMPT_NOT_ACTIVE");
        var grant = sessions.openAuthenticatedSession(attempt.userId(), verifiedAt,
                properties.idleLifetime(), properties.absoluteLifetime(), clientIp);
        jdbc.sql("UPDATE auth.sessions SET assurance_policy = :policy WHERE id = :id")
                .param("policy", attempt.policy()).param("id", grant.sessionId()).update();
        jdbc.sql("""
                UPDATE auth.authentication_attempts SET state = 'COMPLETED', completed_session_id = :session,
                    version = version + 1 WHERE id = :id
                """).param("session", grant.sessionId()).param("id", id).update();
        return grant;
    }

    private Optional<Attempt> findAttempt(UUID id, boolean lock) {
        return jdbc.sql("""
                SELECT id, user_id, state, expires_at, challenge_id, assurance_policy,
                identity_security_version, risk_decision_id
                FROM auth.authentication_attempts WHERE id = :id
                """ + (lock ? " FOR UPDATE" : "")).param("id", id).query((rs, row) -> new Attempt(
                        rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class), rs.getString("state"),
                        rs.getTimestamp("expires_at").toInstant(), rs.getObject("challenge_id", UUID.class),
                        rs.getString("assurance_policy"), rs.getLong("identity_security_version"),
                        rs.getObject("risk_decision_id", UUID.class))).optional();
    }
}
