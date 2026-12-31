package ua.obs.auth.login;

import ua.obs.auth.audit.AuditTrail;
import ua.obs.auth.audit.AuditContext;

import ua.obs.antifraud.api.v1.SecurityEventType;
import ua.obs.auth.integration.RiskEventOutbox;
import static ua.obs.auth.grpc.RequestValidation.identifier;
import static ua.obs.auth.grpc.RequestValidation.requiredText;

import com.google.protobuf.Timestamp;
import io.grpc.Status;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.auth.api.v1.IssueActivationGrantRequest;
import ua.obs.auth.api.v1.IssueActivationGrantResponse;
import ua.obs.auth.domain.OpaqueSecretDigests;
import ua.obs.auth.domain.UuidV7Generator;
import ua.obs.auth.grpc.GrpcErrors;

/** One-time activation never opens a session or bypasses MFA. */
@Service
@ConditionalOnProperty(name = "auth.login.enabled", havingValue = "true")
public class ActivationService {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }

    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;
    private final UuidReferenceCodec references;
    private final OpaqueSecretDigests secrets;
    private final UuidV7Generator ids;
    private final Clock clock;
    private final LoginStore login;
    private final RiskEventOutbox riskEvents;
    private final Duration lifetime;
    private final BCryptPasswordEncoder passwords = new BCryptPasswordEncoder(12);

    public ActivationService(JdbcClient jdbc, PlatformTransactionManager transactions, UuidReferenceCodec references,
                             OpaqueSecretDigests secrets, UuidV7Generator ids, Clock clock, LoginStore login, RiskEventOutbox riskEvents,
                             @Value("${auth.activation.grant-lifetime:PT24H}") Duration lifetime) {
        this.jdbc = jdbc;
        this.transaction = new TransactionTemplate(transactions);
        this.transaction.setTimeout(10);
        this.references = references;
        this.secrets = secrets;
        this.ids = ids;
        this.clock = clock;
        this.login = login;
        this.riskEvents = riskEvents;
        this.lifetime = lifetime;
        if (lifetime.isNegative() || lifetime.isZero() || lifetime.compareTo(Duration.ofDays(7)) > 0) {
            throw new IllegalArgumentException("Activation lifetime must be positive and at most seven days");
        }
    }

    public IssueActivationGrantResponse issue(String caller, IssueActivationGrantRequest request) {
        return issue(caller, request, false);
    }

    /**
     * Replays the committed issuance receipt after a messaging crash, even if its grant is no longer live.
     * This never renews a grant, extends its expiry, restores revocation or changes redemption checks.
     */
    public IssueActivationGrantResponse issueForOnboarding(String caller, IssueActivationGrantRequest request) {
        return issue(caller, request, true);
    }

    private IssueActivationGrantResponse issue(String caller, IssueActivationGrantRequest request, boolean preserveReceipt) {
        caller = requiredText(caller, 512);
        String key = requiredText(request.getIdempotencyKey(), 128);
        UUID user = identifier(request.getUserId());
        String name = normalizedLogin(request.getLoginIdentifier());
        String trustedCaller = caller;
        return transaction.execute(tx -> {
            advisory("request", trustedCaller + ":" + key);
            var previous = jdbc.sql("""
                    SELECT g.* FROM auth.activation_requests r JOIN auth.activation_grants g ON g.id = r.grant_id
                    WHERE r.caller_id = :caller AND r.idempotency_key = :key
                    """).param("caller", trustedCaller).param("key", key).query(ActivationService::grant).optional();
            if (previous.isPresent()) {
                Grant old = previous.get();
                if (!old.user().equals(user) || !old.login().equals(name)) throw error(Status.FAILED_PRECONDITION, "IDEMPOTENCY_CONFLICT");
                if (!preserveReceipt && !old.live(clock.instant())) throw error(Status.FAILED_PRECONDITION, "ACTIVATION_GRANT_INACTIVE");
                return response(old);
            }
            // All issuance and redemption use login -> identity -> grant ordering.
            advisory("login", name);
            String status = jdbc.sql("SELECT status FROM auth.identities WHERE user_id = :id FOR UPDATE")
                    .param("id", user).query(String.class).optional()
                    .orElseThrow(() -> error(Status.NOT_FOUND, "IDENTITY_NOT_FOUND"));
            if (!status.equals("PENDING_ACTIVATION")) throw error(Status.FAILED_PRECONDITION, "IDENTITY_NOT_PENDING");
            var assigned = jdbc.sql("SELECT user_id FROM auth.login_identifiers WHERE type = 'LOGIN' AND normalized_value = :name")
                    .param("name", name).query(UUID.class).optional();
            if (assigned.isPresent()) throw error(Status.ALREADY_EXISTS, "LOGIN_UNAVAILABLE");
            var reservedForUser = jdbc.sql("SELECT normalized_value FROM auth.activation_login_reservations WHERE user_id = :user")
                    .param("user", user).query(String.class).optional();
            if (reservedForUser.isPresent() && !reservedForUser.get().equals(name)) {
                throw error(Status.FAILED_PRECONDITION, "LOGIN_ALREADY_ASSIGNED");
            }
            Instant now = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.MICROS);
            jdbc.sql("""
                    INSERT INTO auth.activation_login_reservations(normalized_value, user_id, created_at)
                    VALUES (:name, :user, :now) ON CONFLICT DO NOTHING
                    """).param("name", name).param("user", user).param("now", sql(now)).update();
            UUID reserved = jdbc.sql("SELECT user_id FROM auth.activation_login_reservations WHERE normalized_value = :name")
                    .param("name", name).query(UUID.class).single();
            if (!reserved.equals(user)) throw error(Status.ALREADY_EXISTS, "LOGIN_UNAVAILABLE");
            jdbc.sql("UPDATE auth.activation_grants SET revoked_at = :now WHERE user_id = :user AND used_at IS NULL AND revoked_at IS NULL")
                    .param("now", sql(now)).param("user", user).update();
            UUID id = ids.nextId();
            String secret = secrets.createSecret();
            Instant expires = now.plus(lifetime).truncatedTo(java.time.temporal.ChronoUnit.MICROS);
            String encrypted = references.sealActivationSecret(secret);
            jdbc.sql("""
                    INSERT INTO auth.activation_grants(id,user_id,login_identifier,digest,encrypted_secret,expires_at,created_at)
                    VALUES (:id,:user,:name,:digest,:encrypted,:expires,:now)
                    """).param("id", id).param("user", user).param("name", name).param("digest", secrets.digest(secret))
                    .param("encrypted", encrypted).param("expires", sql(expires)).param("now", sql(now)).update();
            jdbc.sql("""
                    INSERT INTO auth.activation_requests(caller_id,idempotency_key,user_id,login_identifier,grant_id)
                    VALUES (:caller,:key,:user,:name,:id)
                    """).param("caller", trustedCaller).param("key", key).param("user", user).param("name", name).param("id", id).update();
            audit(trustedCaller, user, "ACTIVATION_ISSUED", now);
            auditTrail.success(AuditContext.workload(trustedCaller), "ACTIVATION_ISSUED", "CREATE", "ACTIVATION_GRANT", id.toString(), null);
            return IssueActivationGrantResponse.newBuilder().setActivationSecret(secret).setExpiresAt(timestamp(expires)).build();
        });
    }

    public void activate(String secret, String password, String clientIp) {
        if (!login.addressAllowed("activation-ip", clientIp, 10)) throw new LoginRejected("RATE_LIMITED");
        validatePassword(password);
        if (!secrets.isCanonical(secret)) throw rejected();
        byte[] digest = secrets.digest(secret);
        if (!login.rateAllowed("activation-secret", HexFormat.of().formatHex(digest), 5)) throw new LoginRejected("RATE_LIMITED");
        // Costly password hashing happens before acquiring any row lock.
        String hash = passwords.encode(password);
        transaction.executeWithoutResult(tx -> {
            Grant candidate = jdbc.sql("SELECT * FROM auth.activation_grants WHERE digest = :digest")
                    .param("digest", digest).query(ActivationService::grant).optional().orElseThrow(ActivationService::rejected);
            advisory("login", candidate.login());
            String status = jdbc.sql("SELECT status FROM auth.identities WHERE user_id = :user FOR UPDATE")
                    .param("user", candidate.user()).query(String.class).optional().orElseThrow(ActivationService::rejected);
            Grant current = jdbc.sql("SELECT * FROM auth.activation_grants WHERE digest = :digest FOR UPDATE")
                    .param("digest", digest).query(ActivationService::grant).single();
            Instant now = clock.instant();
            if (!status.equals("PENDING_ACTIVATION") || !current.live(now)) throw rejected();
            jdbc.sql("""
                    INSERT INTO auth.login_identifiers(id,user_id,type,normalized_value,verified_at)
                    VALUES (:id,:user,'LOGIN',:login,:now)
                    """).param("id", ids.nextId()).param("user", current.user()).param("login", current.login()).param("now", sql(now)).update();
            jdbc.sql("""
                    INSERT INTO auth.password_credentials(user_id,password_hash,changed_at,must_change)
                    VALUES (:user,:hash,:now,false)
                    """).param("user", current.user()).param("hash", hash).param("now", sql(now)).update();
            jdbc.sql("UPDATE auth.identities SET status = 'ACTIVE', security_version = security_version + 1, updated_at = :now WHERE user_id = :user")
                    .param("now", sql(now)).param("user", current.user()).update();
            jdbc.sql("UPDATE auth.activation_grants SET used_at = :now WHERE id = :id")
                    .param("now", sql(now)).param("id", current.id()).update();
            audit("http:activation", current.user(), "IDENTITY_ACTIVATED", now);
            auditTrail.success(AuditContext.customer(current.user(), null, null, null, "WEB"),
                    "IDENTITY_ACTIVATED", "UPDATE", "IDENTITY", current.user().toString(), null);
            riskEvents.securityEvent(current.user(), SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET);
        });
    }

    public static String normalizedLogin(String value) {
        String result = requiredText(value, 255).strip().toLowerCase(Locale.ROOT);
        if (!result.matches("[a-z0-9][a-z0-9._-]{2,63}")) throw error(Status.INVALID_ARGUMENT, "INVALID_LOGIN");
        return result;
    }

    private static void validatePassword(String password) {
        if (password == null || password.codePointCount(0, password.length()) < 12
                || password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 72
                || password.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Password must contain at least 12 characters and at most 72 UTF-8 bytes");
        }
    }

    private IssueActivationGrantResponse response(Grant grant) {
        return IssueActivationGrantResponse.newBuilder().setActivationSecret(references.openActivationSecret(grant.encrypted()))
                .setExpiresAt(timestamp(grant.expires())).build();
    }
    private void advisory(String scope, String key) {
        jdbc.sql("SELECT pg_advisory_xact_lock(hashtextextended(:key,0))")
                .param("key", "activation:" + scope + ":" + key).query((rs, row) -> true).single();
    }
    private void audit(String caller, UUID user, String action, Instant now) {
        jdbc.sql("INSERT INTO auth.audit_records(event_id,actor_id,subject_id,action,result,occurred_at) VALUES (:id,:caller,:user,:action,'SUCCESS',:now)")
                .param("id", ids.nextId()).param("caller", caller).param("user", user).param("action", action).param("now", sql(now)).update();
    }
    private static Grant grant(ResultSet rs, int row) throws SQLException {
        var used = rs.getTimestamp("used_at");
        var revoked = rs.getTimestamp("revoked_at");
        return new Grant(rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class), rs.getString("login_identifier"),
                rs.getString("encrypted_secret"), rs.getTimestamp("expires_at").toInstant(), used != null, revoked != null);
    }
    private record Grant(UUID id, UUID user, String login, String encrypted, Instant expires, boolean used, boolean revoked) {
        boolean live(Instant now) { return !used && !revoked && now.isBefore(expires); }
        @Override public String toString() { return "ActivationGrant[REDACTED]"; }
    }
    private static java.sql.Timestamp sql(Instant value) { return java.sql.Timestamp.from(value); }
    private static Timestamp timestamp(Instant value) { return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build(); }
    private static LoginRejected rejected() { return new LoginRejected("ACTIVATION_REJECTED"); }
    private static io.grpc.StatusRuntimeException error(Status status, String code) { return GrpcErrors.failure(status, code, "Activation operation rejected"); }
}
