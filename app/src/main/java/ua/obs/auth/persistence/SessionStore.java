package ua.obs.auth.persistence;

import ua.obs.auth.audit.AuditTrail;
import ua.obs.auth.audit.AuditContext;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import ua.obs.auth.api.v1.SessionDenialReason;
import ua.obs.auth.domain.OpaqueSecretDigests;
import ua.obs.auth.domain.SessionSnapshot;
import ua.obs.auth.domain.UuidV7Generator;

@Repository
public class SessionStore {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }

    private final JdbcClient jdbc;
    private final Clock clock;
    private final UuidV7Generator ids;
    private final OpaqueSecretDigests secrets;

    public SessionStore(JdbcClient jdbc, Clock clock, UuidV7Generator ids, OpaqueSecretDigests secrets) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.ids = ids;
        this.secrets = secrets;
    }

    public enum RotationOutcome { ROTATED, INVALID, REUSE_DETECTED }

    public record SessionGrant(UUID userId, UUID sessionId, String refreshToken, Instant expiresAt) {
        @Override
        public String toString() {
            return "SessionGrant[sessionId=" + sessionId + ", refreshToken=REDACTED]";
        }
    }

    public record RotationResult(RotationOutcome outcome, SessionGrant grant) { }

    public record SessionOwner(UUID userId, UUID sessionId) { }

    private record TokenSnapshot(UUID id, UUID familyId, Instant expiresAt, boolean consumed, boolean revoked) { }

    // Never expose directly as an external or generic interservice session-creation API.
    @Transactional
    public SessionGrant openAuthenticatedSession(UUID userId, Instant mfaVerifiedAt,
            Duration idleLifetime, Duration absoluteLifetime) {
        return openAuthenticatedSession(userId, mfaVerifiedAt, idleLifetime, absoluteLifetime, null);
    }

    @Transactional
    public SessionGrant openAuthenticatedSession(UUID userId, Instant mfaVerifiedAt,
            Duration idleLifetime, Duration absoluteLifetime, String clientIp) {
        validateLifetimes(idleLifetime, absoluteLifetime);
        Instant now = clock.instant();
        if (mfaVerifiedAt != null && mfaVerifiedAt.isAfter(now)) {
            throw new IllegalArgumentException("MFA verification cannot be in the future");
        }
        var identity = jdbc.sql("SELECT status, security_version FROM auth.identities WHERE user_id = :id FOR UPDATE")
                .param("id", userId).query((rs, row) -> {
                    if (!"ACTIVE".equals(rs.getString("status"))) {
                        throw new IllegalStateException("Identity is not active");
                    }
                    return rs.getLong("security_version");
                }).optional().orElseThrow(() -> new IllegalStateException("Identity is missing"));
        UUID sessionId = ids.nextId();
        Instant expiry = now.plus(absoluteLifetime);
        jdbc.sql("""
                INSERT INTO auth.sessions(id, user_id, status, security_version, authenticated_at,
                    mfa_verified_at, idle_expires_at, absolute_expires_at)
                VALUES (:id, :user_id, 'ACTIVE', :security_version, :now, :mfa, :idle, :absolute)
                """).param("id", sessionId).param("user_id", userId).param("security_version", identity)
                .param("now", Timestamp.from(now))
                .param("mfa", mfaVerifiedAt == null ? null : Timestamp.from(mfaVerifiedAt))
                .param("idle", Timestamp.from(now.plus(idleLifetime))).param("absolute", Timestamp.from(expiry)).update();
        String secret = secrets.createSecret();
        persistToken(ids.nextId(), sessionId, ids.nextId(), secret, now, expiry);
        audit(userId, "SESSION_OPENED", now);
        auditTrail.success(AuditContext.customer(userId, null, null, sessionId, "WEB")
                .withIpAddress(clientIp).withAuthMethod(mfaVerifiedAt == null ? "PASSWORD" : "PASSWORD_TOTP"),
                "USER_LOGIN", "LOGIN", "SESSION", sessionId.toString(), 1L);
        return new SessionGrant(userId, sessionId, secret, expiry);
    }

    @Transactional
    public RotationResult rotateRefreshSecret(String secret, Duration idleLifetime) {
        if (idleLifetime == null || idleLifetime.isZero() || idleLifetime.isNegative()) {
            throw new IllegalArgumentException("Positive idle lifetime required");
        }
        if (!secrets.isCanonical(secret)) {
            auditTrail.outcome(AuditContext.anonymous("WEB"), "REFRESH_TOKEN_ROTATED", "UPDATE", null, null, null, "DENIED", "INVALID_REFRESH_TOKEN");
            return new RotationResult(RotationOutcome.INVALID, null);
        }
        byte[] digest = secrets.digest(secret);
        var sessionId = jdbc.sql("SELECT session_id FROM auth.refresh_tokens WHERE digest = :digest")
                .param("digest", digest).query(UUID.class).optional();
        if (sessionId.isEmpty()) {
            auditTrail.outcome(AuditContext.anonymous("WEB"), "REFRESH_TOKEN_ROTATED", "UPDATE", null, null, null, "DENIED", "INVALID_REFRESH_TOKEN");
            return new RotationResult(RotationOutcome.INVALID, null);
        }
        // Serializes every refresh and logout for this session. No network calls inside the transaction.
        var session = jdbc.sql("SELECT user_id FROM auth.sessions WHERE id = :id FOR UPDATE")
                .param("id", sessionId.get()).query(UUID.class).optional();
        if (session.isEmpty()) {
            auditTrail.outcome(AuditContext.anonymous("WEB"), "REFRESH_TOKEN_ROTATED", "UPDATE", null, null, null, "DENIED", "INVALID_REFRESH_TOKEN");
            return new RotationResult(RotationOutcome.INVALID, null);
        }
        var token = jdbc.sql("""
                SELECT id, family_id, expires_at, consumed_at, revoked_at FROM auth.refresh_tokens
                WHERE digest = :digest FOR UPDATE
                """).param("digest", digest).query((rs, row) -> new TokenSnapshot(rs.getObject("id", UUID.class),
                        rs.getObject("family_id", UUID.class), rs.getTimestamp("expires_at").toInstant(),
                        rs.getTimestamp("consumed_at") != null, rs.getTimestamp("revoked_at") != null)).single();
        Instant now = clock.instant();
        if (token.consumed()) {
            revokeLockedSession(session.get(), sessionId.get(), now);
            audit(session.get(), "REFRESH_REUSE_DETECTED", now);
            var context = AuditContext.customer(session.get(), null, null, sessionId.get(), "WEB");
            auditTrail.outcome(context, "REFRESH_TOKEN_ROTATED", "UPDATE", "SESSION", sessionId.get().toString(), null, "DENIED", "REFRESH_TOKEN_REUSE");
            auditTrail.success(context, "SESSION_REVOKED", "LOGOUT", "SESSION", sessionId.get().toString(), null);
            // Return rather than throw, so revocation commits before caller reports rejection.
            return new RotationResult(RotationOutcome.REUSE_DETECTED, null);
        }
        var snapshot = jdbc.sql("""
                SELECT s.status AS session_status, i.status AS identity_status,
                    s.security_version AS session_security_version, i.security_version AS identity_security_version,
                    s.idle_expires_at, s.absolute_expires_at, s.authenticated_at, s.mfa_verified_at, s.assurance_policy
                FROM auth.sessions s JOIN auth.identities i ON i.user_id = s.user_id WHERE s.id = :id
                """).param("id", sessionId.get()).query((rs, row) -> {
                    var mfa = rs.getTimestamp("mfa_verified_at");
                    return new SessionSnapshot(rs.getString("session_status"), rs.getString("identity_status"),
                            rs.getLong("session_security_version"), rs.getLong("identity_security_version"),
                            rs.getTimestamp("idle_expires_at").toInstant(), rs.getTimestamp("absolute_expires_at").toInstant(),
                            rs.getTimestamp("authenticated_at").toInstant(), mfa == null ? null : mfa.toInstant(),
                            rs.getString("assurance_policy"));
                }).single();
        if (token.revoked() || !now.isBefore(token.expiresAt())
                || snapshot.evaluateAt(now) != SessionDenialReason.SESSION_DENIAL_REASON_NONE) {
            auditTrail.outcome(AuditContext.anonymous("WEB"), "REFRESH_TOKEN_ROTATED", "UPDATE", null, null, null, "DENIED", "INVALID_REFRESH_TOKEN");
            return new RotationResult(RotationOutcome.INVALID, null);
        }
        UUID successor = ids.nextId();
        String nextSecret = secrets.createSecret();
        persistToken(successor, sessionId.get(), token.familyId(), nextSecret, now, snapshot.absoluteExpiresAt());
        jdbc.sql("UPDATE auth.refresh_tokens SET consumed_at = :now, successor_id = :next WHERE id = :id")
                .param("now", Timestamp.from(now)).param("next", successor).param("id", token.id()).update();
        Instant nextIdle = now.plus(idleLifetime);
        if (nextIdle.isAfter(snapshot.absoluteExpiresAt())) {
            nextIdle = snapshot.absoluteExpiresAt();
        }
        jdbc.sql("UPDATE auth.sessions SET idle_expires_at = :idle, version = version + 1 WHERE id = :id")
                .param("idle", Timestamp.from(nextIdle)).param("id", sessionId.get()).update();
        audit(session.get(), "REFRESH_ROTATED", now);
        auditTrail.success(AuditContext.customer(session.get(), null, null, sessionId.get(), "WEB"),
                "REFRESH_TOKEN_ROTATED", "UPDATE", "SESSION", sessionId.get().toString(), null);
        return new RotationResult(RotationOutcome.ROTATED,
                new SessionGrant(session.get(), sessionId.get(), nextSecret, snapshot.absoluteExpiresAt()));
    }

    /** The active session a refresh secret belongs to; neither rotates nor consumes the secret. */
    public Optional<SessionOwner> activeSessionOf(String refreshSecret) {
        if (!secrets.isCanonical(refreshSecret)) return Optional.empty();
        return jdbc.sql("""
                SELECT s.user_id, s.id FROM auth.refresh_tokens t JOIN auth.sessions s ON s.id = t.session_id
                WHERE t.digest = :digest AND s.status = 'ACTIVE'
                """).param("digest", secrets.digest(refreshSecret))
                .query((rs, row) -> new SessionOwner(rs.getObject("user_id", UUID.class), rs.getObject("id", UUID.class)))
                .optional();
    }

    @Transactional
    public void revokeSession(UUID userId, UUID sessionId) {
        var matching = jdbc.sql("SELECT id FROM auth.sessions WHERE id = :id AND user_id = :user AND status = 'ACTIVE' FOR UPDATE")
                .param("id", sessionId).param("user", userId).query(UUID.class).optional();
        if (matching.isPresent()) {
            Instant now = clock.instant();
            revokeLockedSession(userId, sessionId, now);
            audit(userId, "SESSION_REVOKED", now);
            auditTrail.success(AuditContext.customer(userId, null, null, sessionId, "WEB"),
                    "USER_LOGOUT", "LOGOUT", "SESSION", sessionId.toString(), null);
        }
    }

    @Transactional
    public void recordProfileSelection(UUID user, UUID session, UUID profile, UUID company, String clientIp) {
        auditTrail.success(AuditContext.customer(user, profile, company, session, "WEB").withIpAddress(clientIp),
                "PROFILE_ACCESS_ISSUED", "UPDATE", "SESSION", session.toString(), null);
    }

    private void revokeLockedSession(UUID userId, UUID sessionId, Instant now) {
        jdbc.sql("""
                UPDATE auth.sessions SET status = 'REVOKED', revoked_at = COALESCE(revoked_at, :now),
                    version = version + 1 WHERE id = :id AND user_id = :user
                """).param("now", Timestamp.from(now)).param("id", sessionId).param("user", userId).update();
        jdbc.sql("UPDATE auth.refresh_tokens SET revoked_at = COALESCE(revoked_at, :now) WHERE session_id = :id")
                .param("now", Timestamp.from(now)).param("id", sessionId).update();
    }

    private void persistToken(UUID id, UUID sessionId, UUID familyId, String secret, Instant now, Instant expiry) {
        jdbc.sql("""
                INSERT INTO auth.refresh_tokens(id, session_id, family_id, digest, expires_at, created_at)
                VALUES (:id, :session, :family, :digest, :expiry, :now)
                """).param("id", id).param("session", sessionId).param("family", familyId)
                .param("digest", secrets.digest(secret)).param("expiry", Timestamp.from(expiry))
                .param("now", Timestamp.from(now)).update();
    }

    private void audit(UUID userId, String action, Instant now) {
        jdbc.sql("""
                INSERT INTO auth.audit_records(event_id, actor_id, subject_id, action, result, occurred_at)
                VALUES (:id, 'obs-auth-service', :user, :action, 'SUCCESS', :now)
                """).param("id", ids.nextId()).param("user", userId).param("action", action)
                .param("now", Timestamp.from(now)).update();
    }

    private static void validateLifetimes(Duration idle, Duration absolute) {
        if (idle == null || absolute == null || idle.isNegative() || idle.isZero()
                || absolute.isNegative() || absolute.isZero() || idle.compareTo(absolute) > 0) {
            throw new IllegalArgumentException("Positive idle lifetime <= absolute lifetime required");
        }
    }
}
