package ua.obs.auth.persistence;

import ua.obs.auth.audit.AuditTrail;
import ua.obs.auth.audit.AuditContext;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import ua.obs.auth.api.v1.IdentityStatus;
import ua.obs.auth.domain.SessionSnapshot;
import ua.obs.auth.domain.UuidV7Generator;

@Repository
public class IdentityStore {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }

    private final JdbcClient jdbc;
    private final UuidV7Generator ids;
    private final Clock clock;

    public IdentityStore(JdbcClient jdbc, UuidV7Generator ids, Clock clock) {
        this.jdbc = jdbc;
        this.ids = ids;
        this.clock = clock;
    }

    public record ProvisionedIdentity(UUID userId, IdentityStatus status) { }

    public static class ProvisioningConflict extends RuntimeException { }

    @Transactional
    public ProvisionedIdentity provision(String caller, String key, String source, String subject) {
        // Serializes same-key requests before checking the persisted response.
        // Hash collisions only serialize unrelated calls; they do not mix records.
        jdbc.sql("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))")
                .param("lock_key", caller.length() + ":" + caller + key)
                .query((rs, row) -> true).single();
        var previous = jdbc.sql("""
                SELECT source_system, source_subject_id, user_id, result_status
                FROM auth.provisioning_requests WHERE caller_id = :caller AND idempotency_key = :key
                """).param("caller", caller).param("key", key).query((rs, row) -> {
                    if (!source.equals(rs.getString("source_system"))
                            || !subject.equals(rs.getString("source_subject_id"))) {
                        throw new ProvisioningConflict();
                    }
                    return new ProvisionedIdentity(rs.getObject("user_id", UUID.class),
                            toStatus(rs.getString("result_status")));
                }).optional();
        if (previous.isPresent()) {
            return previous.get();
        }
        var now = Timestamp.from(clock.instant());
        int created = jdbc.sql("""
                INSERT INTO auth.identities(user_id, source_system, source_subject_id, status, created_at, updated_at)
                VALUES (:id, :source, :subject, 'PENDING_ACTIVATION', :now, :now)
                ON CONFLICT (source_system, source_subject_id) DO NOTHING
                """).param("id", ids.nextId()).param("source", source).param("subject", subject)
                .param("now", now).update();
        var identity = jdbc.sql("""
                SELECT user_id, status FROM auth.identities
                WHERE source_system = :source AND source_subject_id = :subject
                """).param("source", source).param("subject", subject)
                .query((rs, row) -> new ProvisionedIdentity(rs.getObject("user_id", UUID.class),
                        toStatus(rs.getString("status")))).single();
        jdbc.sql("""
                INSERT INTO auth.provisioning_requests
                (caller_id, idempotency_key, source_system, source_subject_id, user_id, result_status, created_at)
                VALUES (:caller, :key, :source, :subject, :user_id, :status, :now)
                """).param("caller", caller).param("key", key).param("source", source)
                .param("subject", subject).param("user_id", identity.userId())
                .param("status", identity.status().name().substring("IDENTITY_STATUS_".length()))
                .param("now", now).update();
        jdbc.sql("""
                INSERT INTO auth.audit_records(event_id, actor_id, subject_id, action, result, occurred_at)
                VALUES (:id, :caller, :user_id, 'IDENTITY_PROVISIONED', 'SUCCESS', :now)
                """).param("id", ids.nextId()).param("caller", caller)
                .param("user_id", identity.userId()).param("now", now).update();
        if (created == 1) auditTrail.success(AuditContext.workload(caller), "IDENTITY_PROVISIONED", "CREATE", "IDENTITY", identity.userId().toString(), 0L);
        return identity;
    }

    public Optional<IdentityStatus> findIdentityStatus(UUID userId) {
        return jdbc.sql("SELECT status FROM auth.identities WHERE user_id = :id")
                .param("id", userId).query((rs, row) -> toStatus(rs.getString("status"))).optional();
    }

    public Optional<SessionSnapshot> findSession(UUID userId, UUID sessionId) {
        return jdbc.sql("""
                SELECT s.status AS session_status, i.status AS identity_status,
                    s.security_version AS session_security_version, i.security_version AS identity_security_version,
                    s.idle_expires_at, s.absolute_expires_at, s.authenticated_at, s.mfa_verified_at, s.assurance_policy
                FROM auth.sessions s JOIN auth.identities i ON i.user_id = s.user_id
                WHERE s.id = :session_id AND s.user_id = :user_id
                """).param("session_id", sessionId).param("user_id", userId)
                .query((rs, row) -> {
                    var mfa = rs.getTimestamp("mfa_verified_at");
                    return new SessionSnapshot(rs.getString("session_status"), rs.getString("identity_status"),
                            rs.getLong("session_security_version"), rs.getLong("identity_security_version"),
                            rs.getTimestamp("idle_expires_at").toInstant(),
                            rs.getTimestamp("absolute_expires_at").toInstant(),
                            rs.getTimestamp("authenticated_at").toInstant(), mfa == null ? null : mfa.toInstant(),
                            rs.getString("assurance_policy"));
                }).optional();
    }

    private static IdentityStatus toStatus(String status) {
        return IdentityStatus.valueOf("IDENTITY_STATUS_" + status);
    }
}
