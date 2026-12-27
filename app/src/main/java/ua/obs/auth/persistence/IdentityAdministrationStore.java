package ua.obs.auth.persistence;

import ua.obs.auth.audit.AuditTrail;
import ua.obs.auth.audit.AuditContext;

import ua.obs.antifraud.api.v1.SecurityEventType;
import ua.obs.auth.integration.RiskEventOutbox;
import com.google.protobuf.InvalidProtocolBufferException;
import io.grpc.Status;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import ua.obs.auth.api.v1.*;
import ua.obs.auth.domain.UuidV7Generator;
import ua.obs.auth.grpc.GrpcErrors;
import ua.obs.auth.grpc.RequestValidation;

@Repository
public class IdentityAdministrationStore {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }

    private final JdbcClient jdbc;
    private final Clock clock;
    private final UuidV7Generator ids;
    private final RiskEventOutbox riskEvents;
    public IdentityAdministrationStore(JdbcClient jdbc, Clock clock, UuidV7Generator ids, RiskEventOutbox riskEvents) {
        this.jdbc = jdbc; this.clock = clock; this.ids = ids; this.riskEvents = riskEvents;
    }
    public CustomerIdentity get(String userId) { return load(RequestValidation.identifier(userId), false); }

    @Transactional
    public CustomerIdentity setStatus(String caller, SetIdentityStatusRequest request) {
        RequestValidation.requiredText(caller, 512);
        String key = RequestValidation.requiredText(request.getIdempotencyKey(), 128);
        UUID user = RequestValidation.identifier(request.getUserId());
        UUID actor = employeeId(request.getActorEmployeeId());
        if (request.getExpectedSecurityVersion() < 0 || (request.getStatus() != IdentityStatus.IDENTITY_STATUS_ACTIVE
                && request.getStatus() != IdentityStatus.IDENTITY_STATUS_BLOCKED)) throw failure(Status.INVALID_ARGUMENT, "INVALID_STATUS_CHANGE");
        byte[] digest = digest(request.toByteArray());
        jdbc.sql("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))")
                .param("key", caller.length() + ":" + caller + key).query((rs, row) -> true).single();
        var previous = jdbc.sql("SELECT request_digest, response FROM auth.identity_administration_requests WHERE caller_id=:caller AND idempotency_key=:key")
                .param("caller", caller).param("key", key).query((rs, row) -> new byte[][] {rs.getBytes(1), rs.getBytes(2)}).optional();
        if (previous.isPresent()) {
            if (!MessageDigest.isEqual(digest, previous.get()[0])) throw failure(Status.FAILED_PRECONDITION, "IDEMPOTENCY_CONFLICT");
            try { return CustomerIdentity.parseFrom(previous.get()[1]); }
            catch (InvalidProtocolBufferException e) { throw new IllegalStateException(e); }
        }
        var current = load(user, true);
        if (current.getSecurityVersion() != request.getExpectedSecurityVersion()) throw failure(Status.ABORTED, "SECURITY_VERSION_CONFLICT");
        if (current.getStatus() != IdentityStatus.IDENTITY_STATUS_ACTIVE && current.getStatus() != IdentityStatus.IDENTITY_STATUS_BLOCKED)
            throw failure(Status.FAILED_PRECONDITION, "IDENTITY_TRANSITION_FORBIDDEN");
        var now = Timestamp.from(clock.instant().truncatedTo(ChronoUnit.MICROS));
        if (current.getStatus() != request.getStatus()) {
            jdbc.sql("UPDATE auth.identities SET status=:status, security_version=security_version+1, updated_at=:now WHERE user_id=:user")
                    .param("status", request.getStatus().name().substring("IDENTITY_STATUS_".length()))
                    .param("now", now).param("user", user).update();
            // Identity locking is shared with session creation. Old credentials never regain a live session on unblock.
            jdbc.sql("UPDATE auth.sessions SET status='REVOKED', revoked_at=COALESCE(revoked_at,:now), version=version+1 WHERE user_id=:user AND status='ACTIVE'")
                    .param("now", now).param("user", user).update();
            jdbc.sql("UPDATE auth.refresh_tokens r SET revoked_at=COALESCE(r.revoked_at,:now) FROM auth.sessions s WHERE r.session_id=s.id AND s.user_id=:user AND r.revoked_at IS NULL")
                    .param("now", now).param("user", user).update();
            riskEvents.securityEvent(user, request.getStatus() == IdentityStatus.IDENTITY_STATUS_BLOCKED
                    ? SecurityEventType.SECURITY_EVENT_TYPE_IDENTITY_BLOCKED : SecurityEventType.SECURITY_EVENT_TYPE_IDENTITY_UNBLOCKED);
        }
        var result = load(user, false);
        jdbc.sql("INSERT INTO auth.identity_administration_requests(caller_id,idempotency_key,request_digest,response,user_id,created_at) VALUES (:caller,:key,:digest,:response,:user,:now)")
                .param("caller", caller).param("key", key).param("digest", digest).param("response", result.toByteArray()).param("user", user).param("now", now).update();
        jdbc.sql("INSERT INTO auth.audit_records(event_id,actor_id,actor_employee_id,subject_id,action,result,occurred_at) VALUES (:event,:caller,:actor,:user,:action,'SUCCESS',:now)")
                .param("event", ids.nextId()).param("caller", caller).param("actor", actor).param("user", user)
                .param("action", request.getStatus() == IdentityStatus.IDENTITY_STATUS_BLOCKED ? "IDENTITY_BLOCKED" : "IDENTITY_UNBLOCKED").param("now", now).update();
        if (current.getStatus() != request.getStatus()) auditTrail.success(AuditContext.workload(caller),
                request.getStatus() == IdentityStatus.IDENTITY_STATUS_BLOCKED ? "IDENTITY_BLOCKED" : "IDENTITY_UNBLOCKED",
                "UPDATE", "IDENTITY", user.toString(), result.getSecurityVersion());
        return result;
    }
    private CustomerIdentity load(UUID user, boolean lock) {
        return jdbc.sql("SELECT user_id,status,security_version,updated_at FROM auth.identities WHERE user_id=:user" + (lock ? " FOR UPDATE" : ""))
                .param("user", user).query((rs, row) -> {
                    var updated = rs.getTimestamp("updated_at").toInstant();
                    return CustomerIdentity.newBuilder().setUserId(rs.getObject("user_id", UUID.class).toString())
                            .setStatus(IdentityStatus.valueOf("IDENTITY_STATUS_" + rs.getString("status")))
                            .setSecurityVersion(rs.getLong("security_version"))
                            .setUpdatedAt(com.google.protobuf.Timestamp.newBuilder().setSeconds(updated.getEpochSecond()).setNanos(updated.getNano())).build();
                }).optional().orElseThrow(() -> failure(Status.NOT_FOUND, "IDENTITY_NOT_FOUND"));
    }
    private static UUID employeeId(String value) {
        try {
            UUID id = UUID.fromString(value);
            if (!id.toString().equals(value) || id.variant() != 2 || id.version() != 4) throw new IllegalArgumentException();
            return id;
        } catch (IllegalArgumentException e) { throw failure(Status.INVALID_ARGUMENT, "INVALID_EMPLOYEE_IDENTIFIER"); }
    }
    private static byte[] digest(byte[] data) {
        try { return MessageDigest.getInstance("SHA-256").digest(data); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    private static io.grpc.StatusRuntimeException failure(Status status, String reason) { return GrpcErrors.failure(status, reason, "Identity administration rejected"); }
}
