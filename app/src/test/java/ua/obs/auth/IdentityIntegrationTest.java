package ua.obs.auth;

import static org.assertj.core.api.Assertions.*;

import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.grpc.server.lifecycle.GrpcServerLifecycle;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import ua.obs.auth.api.v1.*;
import ua.obs.auth.domain.UuidV7Generator;
import ua.obs.auth.persistence.IdentityStore;
import ua.obs.auth.persistence.SessionStore;
import java.time.Duration;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class IdentityIntegrationTest {
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18-alpine");
    static final TlsTestMaterial tls;
    static {
        try {
            tls = new TlsTestMaterial();
            postgres.start();
        } catch (Exception ex) {
            throw new ExceptionInInitializerError(ex);
        }
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", postgres::getJdbcUrl);
        properties.add("spring.datasource.username", postgres::getUsername);
        properties.add("spring.datasource.password", postgres::getPassword);
        properties.add("spring.grpc.server.port", () -> 0);
        properties.add("spring.ssl.bundle.pem.grpc-server.keystore.certificate", () -> tls.authorized.certificate().toString());
        properties.add("spring.ssl.bundle.pem.grpc-server.keystore.private-key", () -> tls.authorized.key().toString());
        properties.add("spring.ssl.bundle.pem.grpc-server.truststore.certificate", () -> tls.caCertificate.toString());
        properties.add("spring.ssl.bundle.pem.grpc-client.keystore.certificate", () -> tls.authorized.certificate().toString());
        properties.add("spring.ssl.bundle.pem.grpc-client.keystore.private-key", () -> tls.authorized.key().toString());
        properties.add("spring.ssl.bundle.pem.grpc-client.truststore.certificate", () -> tls.caCertificate.toString());
        properties.add("auth.grpc.provisioning-callers", () -> "spiffe://obs.test/customer-provisioning");
        properties.add("auth.grpc.identity-readers", () -> "spiffe://obs.test/customer-provisioning");
        properties.add("auth.grpc.session-readers", () -> "spiffe://obs.test/customer-provisioning");
        properties.add("auth.grpc.identity-administrators", () -> "spiffe://obs.test/customer-provisioning");
        properties.add("management.otlp.metrics.export.enabled", () -> false);
        properties.add("management.tracing.enabled", () -> false);
    }

    @Autowired GrpcServerLifecycle server;
    @Autowired JdbcClient jdbc;
    @Autowired IdentityStore store;
    @Autowired UuidV7Generator ids;
    @Autowired SessionStore sessions;
    @Autowired ua.obs.auth.grpc.IdentityGrpcEndpoint identityOperations;
    @Autowired ua.obs.auth.grpc.WorkloadAccessProperties workloadAccess;

    @BeforeEach
    void reset() {
        jdbc.sql("TRUNCATE auth.identities CASCADE").update();
        jdbc.sql("TRUNCATE auth.authentication_rate_buckets").update();
    }

    @AfterAll
    static void cleanup() throws Exception {
        postgres.stop();
        try (var files = java.nio.file.Files.walk(tls.directory)) {
            for (var path : files.sorted(java.util.Comparator.reverseOrder()).toList()) {
                java.nio.file.Files.deleteIfExists(path);
            }
        }
    }

    @Test
    void provisionsOverMtlsAndReplaysOriginalResponse() throws Exception {
        var channel = channel(tls.authorized);
        try {
            var client = CustomerIdentityServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
            var request = ProvisionCustomerIdentityRequest.newBuilder().setIdempotencyKey("request-1")
                    .setSourceSystem("test-bank").setSourceSubjectId("customer-1").build();
            var first = client.provisionCustomerIdentity(request);
            assertThat(UUID.fromString(first.getUserId()).version()).isEqualTo(7);
            assertThat(first.getStatus()).isEqualTo(IdentityStatus.IDENTITY_STATUS_PENDING_ACTIVATION);
            assertThat(client.provisionCustomerIdentity(request)).isEqualTo(first);
            assertThat(client.getIdentityStatus(GetIdentityStatusRequest.newBuilder().setUserId(first.getUserId()).build())
                    .getStatus()).isEqualTo(first.getStatus());
            assertThatThrownBy(() -> client.provisionCustomerIdentity(request.toBuilder().setSourceSubjectId("other").build()))
                    .isInstanceOfSatisfying(StatusRuntimeException.class,
                            error -> assertThat(error.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION));
            assertThat(jdbc.sql("SELECT count(*) FROM auth.identities").query(Long.class).single()).isEqualTo(1);
            assertThat(jdbc.sql("SELECT count(*) FROM auth.audit_records").query(Long.class).single()).isEqualTo(1);
        } finally {
            close(channel);
        }
    }

    @Test
    void kafkaRetryAfterBusinessCommitRecoversOriginalIdentityReceipt() throws Exception {
        String caller="spiffe://obs.test/customer-provisioning";
        var commandId=ua.obs.messaging.ReliableMessages.newId().toString();
        var request=ProvisionCustomerIdentityRequest.newBuilder().setIdempotencyKey(commandId)
                .setSourceSystem("legacy-dbo").setSourceSubjectId("selected-employee").build();
        // Model a crash after provisioning commit, before the messaging reply transaction.
        var committed=identityOperations.provision(caller,request);
        var adapter=new ua.obs.auth.messaging.OnboardingCommandHandler(identityOperations,workloadAccess,caller);
        var command=new ua.obs.messaging.ReliableMessage(commandId,ids.nextId().toString(),commandId,"onboarding","auth","AUTH_PROVISION","COMMAND","");
        var recovered=adapter.handle(command,request.toByteArray());
        assertThat(recovered.outcome()).isEqualTo("SUCCESS");
        assertThat(ProvisionCustomerIdentityResponse.parseFrom(recovered.body())).isEqualTo(committed);
        assertThat(adapter.handle(command,request.toByteArray()).body()).isEqualTo(recovered.body());
        assertThat(jdbc.sql("SELECT count(*) FROM auth.identities").query(Long.class).single()).isEqualTo(1);
        assertThat(jdbc.sql("SELECT count(*) FROM auth.provisioning_requests").query(Long.class).single()).isEqualTo(1);
        assertThat(jdbc.sql("SELECT count(*) FROM auth.audit_records").query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void concurrentProvisioningCreatesOneIdentityAndOneReplayRecord() throws Exception {
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var tasks = new ArrayList<Callable<IdentityStore.ProvisionedIdentity>>();
            for (int i = 0; i < 12; i++) {
                tasks.add(() -> store.provision("spiffe://obs.test/test-caller", "same-key", "test-bank", "same-customer"));
            }
            var results = executor.invokeAll(tasks);
            var expected = results.getFirst().get();
            for (var result : results) {
                assertThat(result.get()).isEqualTo(expected);
            }
            assertThat(jdbc.sql("SELECT count(*) FROM auth.provisioning_requests").query(Long.class).single()).isEqualTo(1);
            assertThat(jdbc.sql("SELECT count(*) FROM auth.identities").query(Long.class).single()).isEqualTo(1);
        }
    }

    @Test
    void aDifferentKeyForTheSameSourceDoesNotCreateAnotherIdentity() {
        var first = store.provision("spiffe://obs.test/test-caller", "key-1", "bank", "customer");
        var second = store.provision("spiffe://obs.test/test-caller", "key-2", "bank", "customer");
        assertThat(second.userId()).isEqualTo(first.userId());
    }

    @Test
    void refreshRotationDetectsReuseAndCommitsSessionRevocation() {
        var identity = activeIdentity();
        var original = sessions.openAuthenticatedSession(identity, Instant.now().minusSeconds(1),
                Duration.ofMinutes(5), Duration.ofHours(1));
        assertThat(original.toString()).doesNotContain(original.refreshToken());
        var rotated = sessions.rotateRefreshSecret(original.refreshToken(), Duration.ofMinutes(5));
        assertThat(rotated.outcome()).isEqualTo(SessionStore.RotationOutcome.ROTATED);
        assertThat(rotated.grant().refreshToken()).isNotEqualTo(original.refreshToken());
        assertThat(sessions.rotateRefreshSecret(original.refreshToken(), Duration.ofMinutes(5)).outcome())
                .isEqualTo(SessionStore.RotationOutcome.REUSE_DETECTED);
        assertThat(store.findSession(identity, original.sessionId()).orElseThrow().sessionStatus()).isEqualTo("REVOKED");
        assertThat(sessions.rotateRefreshSecret(rotated.grant().refreshToken(), Duration.ofMinutes(5)).outcome())
                .isEqualTo(SessionStore.RotationOutcome.INVALID);
        assertThat(jdbc.sql("SELECT count(*) FROM auth.refresh_tokens WHERE revoked_at IS NULL").query(Long.class).single())
                .isZero();
    }

    @Test
    void concurrentRefreshAllowsOneRotationThenRevokesOnReuse() throws Exception {
        var identity = activeIdentity();
        var original = sessions.openAuthenticatedSession(identity, null, Duration.ofMinutes(5), Duration.ofHours(1));
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var tasks = java.util.List.<Callable<SessionStore.RotationResult>>of(
                    () -> sessions.rotateRefreshSecret(original.refreshToken(), Duration.ofMinutes(5)),
                    () -> sessions.rotateRefreshSecret(original.refreshToken(), Duration.ofMinutes(5)));
            var results = executor.invokeAll(tasks);
            assertThat(java.util.List.of(results.get(0).get().outcome(), results.get(1).get().outcome()))
                    .containsExactlyInAnyOrder(SessionStore.RotationOutcome.ROTATED, SessionStore.RotationOutcome.REUSE_DETECTED);
        }
        assertThat(store.findSession(identity, original.sessionId()).orElseThrow().sessionStatus()).isEqualTo("REVOKED");
    }

    @Test
    void logoutCannotRevokeAnotherUsersSessionAndBlocksFutureRefresh() {
        var identity = activeIdentity();
        var grant = sessions.openAuthenticatedSession(identity, null, Duration.ofMinutes(5), Duration.ofHours(1));
        sessions.revokeSession(ids.nextId(), grant.sessionId());
        assertThat(store.findSession(identity, grant.sessionId()).orElseThrow().sessionStatus()).isEqualTo("ACTIVE");
        sessions.revokeSession(identity, grant.sessionId());
        assertThat(sessions.rotateRefreshSecret(grant.refreshToken(), Duration.ofMinutes(5)).outcome())
                .isEqualTo(SessionStore.RotationOutcome.INVALID);
    }

    @Test
    void blockedIdentityAndExpiredSessionCannotRefresh() {
        var identity = activeIdentity();
        var grant = sessions.openAuthenticatedSession(identity, null, Duration.ofMinutes(5), Duration.ofHours(1));
        jdbc.sql("UPDATE auth.identities SET status = 'BLOCKED'").update();
        assertThat(sessions.rotateRefreshSecret(grant.refreshToken(), Duration.ofMinutes(5)).outcome())
                .isEqualTo(SessionStore.RotationOutcome.INVALID);
        jdbc.sql("UPDATE auth.identities SET status = 'ACTIVE'").update();
        jdbc.sql("UPDATE auth.sessions SET idle_expires_at = :expired")
                .param("expired", Timestamp.from(Instant.now().minusSeconds(1))).update();
        assertThat(sessions.rotateRefreshSecret(grant.refreshToken(), Duration.ofMinutes(5)).outcome())
                .isEqualTo(SessionStore.RotationOutcome.INVALID);
    }

    @Test
    void bankBlockUnblockRevokesSessionsAndSupportsIdempotentVersionedChanges() throws Exception {
        var user = activeIdentity();
        var grant = sessions.openAuthenticatedSession(user, Instant.now(), Duration.ofMinutes(5), Duration.ofHours(1));
        var channel = channel(tls.authorized);
        try {
            var client = CustomerIdentityAdministrationServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
            var current = client.getIdentity(GetIdentityRequest.newBuilder().setUserId(user.toString()).build());
            var actor = UUID.randomUUID();
            var block = SetIdentityStatusRequest.newBuilder().setIdempotencyKey("block-user").setUserId(user.toString())
                    .setExpectedSecurityVersion(current.getSecurityVersion()).setStatus(IdentityStatus.IDENTITY_STATUS_BLOCKED)
                    .setActorEmployeeId(actor.toString()).build();
            var blocked = client.setIdentityStatus(block);
            assertThat(blocked.getStatus()).isEqualTo(IdentityStatus.IDENTITY_STATUS_BLOCKED);
            assertThat(blocked.getSecurityVersion()).isEqualTo(current.getSecurityVersion() + 1);
            assertThat(client.setIdentityStatus(block)).isEqualTo(blocked);
            assertThat(store.findSession(user, grant.sessionId()).orElseThrow().sessionStatus()).isEqualTo("REVOKED");
            assertThat(jdbc.sql("SELECT count(*) FROM auth.refresh_tokens WHERE revoked_at IS NULL").query(Long.class).single()).isZero();
            assertThat(jdbc.sql("SELECT actor_employee_id FROM auth.audit_records WHERE action='IDENTITY_BLOCKED'").query(UUID.class).single()).isEqualTo(actor);
            assertThatThrownBy(() -> client.setIdentityStatus(block.toBuilder().setIdempotencyKey("stale").build()))
                    .isInstanceOfSatisfying(StatusRuntimeException.class, ex -> assertThat(ex.getStatus().getCode()).isEqualTo(Status.Code.ABORTED));
            assertThatThrownBy(() -> client.setIdentityStatus(block.toBuilder().setStatus(IdentityStatus.IDENTITY_STATUS_ACTIVE).build()))
                    .isInstanceOfSatisfying(StatusRuntimeException.class, ex -> assertThat(ex.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION));
            var restored = client.setIdentityStatus(block.toBuilder().setIdempotencyKey("unblock-user")
                    .setExpectedSecurityVersion(blocked.getSecurityVersion()).setStatus(IdentityStatus.IDENTITY_STATUS_ACTIVE).build());
            assertThat(restored.getSecurityVersion()).isEqualTo(blocked.getSecurityVersion() + 1);
            assertThat(sessions.rotateRefreshSecret(grant.refreshToken(), Duration.ofMinutes(5)).outcome()).isEqualTo(SessionStore.RotationOutcome.INVALID);
        } finally { close(channel); }
    }

    @Test
    void bankCannotActivatePendingIdentityOrUseCustomerIdentityAsEmployee() throws Exception {
        var user = store.provision("spiffe://obs.test/caller", "pending", "bank", "pending-user").userId();
        var channel = channel(tls.authorized);
        try {
            var client = CustomerIdentityAdministrationServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
            var change = SetIdentityStatusRequest.newBuilder().setIdempotencyKey("bad-activation").setUserId(user.toString())
                    .setActorEmployeeId(UUID.randomUUID().toString()).setStatus(IdentityStatus.IDENTITY_STATUS_ACTIVE).build();
            assertThatThrownBy(() -> client.setIdentityStatus(change)).isInstanceOfSatisfying(StatusRuntimeException.class,
                    ex -> assertThat(ex.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION));
            assertThatThrownBy(() -> client.setIdentityStatus(change.toBuilder().setActorEmployeeId(user.toString()).build()))
                    .isInstanceOfSatisfying(StatusRuntimeException.class, ex -> assertThat(ex.getStatus().getCode()).isEqualTo(Status.Code.INVALID_ARGUMENT));
        } finally { close(channel); }
        var denied = channel(tls.denied);
        try {
            assertThatThrownBy(() -> CustomerIdentityAdministrationServiceGrpc.newBlockingStub(denied).withDeadlineAfter(5, TimeUnit.SECONDS)
                    .getIdentity(GetIdentityRequest.newBuilder().setUserId(user.toString()).build()))
                    .isInstanceOfSatisfying(StatusRuntimeException.class, ex -> assertThat(ex.getStatus().getCode()).isEqualTo(Status.Code.PERMISSION_DENIED));
        } finally { close(denied); }
        // Reader and provisioning allowlists do not authorize the separate administration API.
        assertThat(store.findIdentityStatus(user)).contains(IdentityStatus.IDENTITY_STATUS_PENDING_ACTIVATION);
    }

    private UUID activeIdentity() {
        var identity = store.provision("spiffe://obs.test/caller", "key", "bank", "customer").userId();
        jdbc.sql("UPDATE auth.identities SET status = 'ACTIVE' WHERE user_id = :id").param("id", identity).update();
        return identity;
    }

    @Test
    void rejectsUnlistedWorkloadEvenWithTrustedCertificate() throws Exception {
        var channel = channel(tls.denied);
        try {
            var client = CustomerIdentityServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
            assertThatThrownBy(() -> client.getIdentityStatus(GetIdentityStatusRequest.newBuilder()
                    .setUserId(ids.nextId().toString()).build()))
                    .isInstanceOfSatisfying(StatusRuntimeException.class,
                            error -> assertThat(error.getStatus().getCode()).isEqualTo(Status.Code.PERMISSION_DENIED));
        } finally {
            close(channel);
        }
    }

    @Test
    void rejectsMissingClientCertificate() throws Exception {
        var channel = NettyChannelBuilder.forAddress("localhost", server.getPort())
                .sslContext(GrpcSslContexts.forClient().trustManager(tls.caCertificate.toFile()).build()).build();
        try {
            var client = CustomerIdentityServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
            assertThatThrownBy(() -> client.getIdentityStatus(GetIdentityStatusRequest.newBuilder()
                    .setUserId(ids.nextId().toString()).build())).isInstanceOf(StatusRuntimeException.class);
        } finally {
            close(channel);
        }
    }

    @Test
    void sessionCheckRejectsForeignBlockedRevokedAndExpiredSessions() throws Exception {
        var identity = store.provision("spiffe://obs.test/caller", "key", "bank", "customer");
        UUID sessionId = ids.nextId();
        Instant now = Instant.now();
        jdbc.sql("UPDATE auth.identities SET status = 'ACTIVE' WHERE user_id = :id").param("id", identity.userId()).update();
        jdbc.sql("""
                INSERT INTO auth.sessions(id, user_id, status, security_version, authenticated_at,
                    idle_expires_at, absolute_expires_at)
                VALUES (:id, :user, 'ACTIVE', 0, :now, :idle, :absolute)
                """).param("id", sessionId).param("user", identity.userId())
                .param("now", Timestamp.from(now)).param("idle", Timestamp.from(now.plusSeconds(60)))
                .param("absolute", Timestamp.from(now.plusSeconds(120))).update();
        var channel = channel(tls.authorized);
        try {
            var client = CustomerIdentityServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
            var request = CheckSessionRequest.newBuilder().setUserId(identity.userId().toString()).setSessionId(sessionId.toString()).build();
            assertThat(client.checkSession(request).getActive()).isTrue();
            assertThat(client.checkSession(request.toBuilder().setUserId(ids.nextId().toString()).build()).getActive()).isFalse();
            jdbc.sql("UPDATE auth.identities SET status = 'BLOCKED'").update();
            assertThat(client.checkSession(request).getDenialReason()).isEqualTo(SessionDenialReason.SESSION_DENIAL_REASON_IDENTITY_INACTIVE);
            jdbc.sql("UPDATE auth.identities SET status = 'ACTIVE', security_version = 1").update();
            assertThat(client.checkSession(request).getDenialReason()).isEqualTo(SessionDenialReason.SESSION_DENIAL_REASON_REVOKED);
            jdbc.sql("UPDATE auth.identities SET security_version = 0").update();
            jdbc.sql("UPDATE auth.sessions SET idle_expires_at = :expired").param("expired", Timestamp.from(now.minusSeconds(1))).update();
            assertThat(client.checkSession(request).getDenialReason()).isEqualTo(SessionDenialReason.SESSION_DENIAL_REASON_EXPIRED);
        } finally {
            close(channel);
        }
    }

    private ManagedChannel channel(TlsTestMaterial.Leaf leaf) throws Exception {
        return NettyChannelBuilder.forAddress("localhost", server.getPort())
                .sslContext(GrpcSslContexts.forClient().trustManager(tls.caCertificate.toFile())
                        .keyManager(leaf.certificate().toFile(), leaf.key().toFile()).build()).build();
    }

    private static void close(ManagedChannel channel) throws InterruptedException {
        channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }
}
