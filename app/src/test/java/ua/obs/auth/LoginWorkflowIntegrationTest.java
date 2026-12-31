package ua.obs.auth;

import static org.assertj.core.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.google.protobuf.Timestamp;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.jayway.jsonpath.JsonPath;
import io.grpc.Server;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import io.netty.handler.ssl.ClientAuth;
import jakarta.servlet.http.Cookie;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import ua.obs.auth.domain.UuidV7Generator;
import ua.obs.auth.login.AccessTokenIssuer;
import ua.obs.auth.login.ActivationService;
import ua.obs.auth.api.v1.IssueActivationGrantRequest;
import ua.obs.auth.login.LoginProperties;
import ua.obs.auth.login.JwtKeyBindings;
import ua.obs.auth.login.LoginRejected;
import ua.obs.auth.login.UuidReferenceCodec;
import ua.obs.auth.persistence.IdentityStore;
import org.testcontainers.postgresql.PostgreSQLContainer;
import ua.obs.antifraud.api.v1.*;
import ua.obs.mfa.api.v1.*;
import ua.obs.access.api.v1.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class LoginWorkflowIntegrationTest {
    static final String GATEWAY = "192.0.2.10";
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18-alpine");
    static final TlsTestMaterial tls;
    static final TlsTestMaterial.Leaf signing;
    static final Server dependencies;
    static final AtomicBoolean riskDenied = new AtomicBoolean();
    static final AtomicBoolean profileDenied = new AtomicBoolean();
    static final AtomicInteger riskCalls = new AtomicInteger();
    static final AtomicReference<String> riskAddress = new AtomicReference<>();
    static final java.util.Queue<ReportAuthenticationOutcomeRequest> reportedOutcomes = new java.util.concurrent.ConcurrentLinkedQueue<>();
    static final java.util.Queue<RecordSecurityEventRequest> reportedEvents = new java.util.concurrent.ConcurrentLinkedQueue<>();
    static final AtomicReference<io.grpc.Status> nextEventFailure = new AtomicReference<>();
    static final AtomicReference<AuthenticationFactor> factor = new AtomicReference<>(AuthenticationFactor.AUTHENTICATION_FACTOR_TOTP);
    static final Map<String, String> challengePolicies = new ConcurrentHashMap<>();
    static final UuidV7Generator remoteIds = new UuidV7Generator(Clock.systemUTC());
    static final UUID profileId = remoteIds.nextId();
    static final UUID entityId = remoteIds.nextId();
    static {
        try {
            tls = new TlsTestMaterial();
            signing = tls.signingLeaf("jwt", "EC", 384);
            postgres.start();
            dependencies = NettyServerBuilder.forPort(0)
                    .sslContext(GrpcSslContexts.forServer(tls.authorized.certificate().toFile(), tls.authorized.key().toFile())
                            .trustManager(tls.caCertificate.toFile()).clientAuth(ClientAuth.REQUIRE).build())
                    .addService(new AuthenticationRiskServiceGrpc.AuthenticationRiskServiceImplBase() {
                        @Override public void assessAuthenticationRisk(AssessAuthenticationRiskRequest request,
                                StreamObserver<AssessAuthenticationRiskResponse> observer) {
                            riskCalls.incrementAndGet();
                            riskAddress.set(request.getClientIp());
                            reply(observer, AssessAuthenticationRiskResponse.newBuilder().setUserId(request.getUserId())
                                    .setAuthenticationAttemptId(request.getAuthenticationAttemptId()).setDecisionId(remoteIds.nextId().toString())
                                    .setDecision(riskDenied.get() ? AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_DENY
                                            : AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_ALLOW)
                                    .setValidUntil(timestamp(Instant.now().plusSeconds(240))).build());
                        }
                        @Override public void reportAuthenticationOutcome(ReportAuthenticationOutcomeRequest request,
                                StreamObserver<ReportAuthenticationOutcomeResponse> observer) {
                            reportedOutcomes.add(request);
                            reply(observer, ReportAuthenticationOutcomeResponse.getDefaultInstance());
                        }
                    }).addService(new SecurityEventServiceGrpc.SecurityEventServiceImplBase() {
                        @Override public void recordSecurityEvent(RecordSecurityEventRequest request,
                                StreamObserver<RecordSecurityEventResponse> observer) {
                            var failure = nextEventFailure.getAndSet(null);
                            if (failure != null) {
                                observer.onError(failure.asRuntimeException());
                                return;
                            }
                            reportedEvents.add(request);
                            reply(observer, RecordSecurityEventResponse.getDefaultInstance());
                        }
                    }).addService(new AuthenticationChallengeServiceGrpc.AuthenticationChallengeServiceImplBase() {
                        @Override public void beginAuthenticationChallenge(BeginAuthenticationChallengeRequest request,
                                StreamObserver<BeginAuthenticationChallengeResponse> observer) {
                            String id = remoteIds.nextId().toString();
                            challengePolicies.put(id, request.getRequiredAssurancePolicy());
                            reply(observer, BeginAuthenticationChallengeResponse.newBuilder().setChallengeId(id)
                                    .setFactor(factor.get()).setExpiresAt(request.getAttemptExpiresAt()).build());
                        }
                        @Override public void verifyAuthenticationChallenge(VerifyAuthenticationChallengeRequest request,
                                StreamObserver<VerifyAuthenticationChallengeResponse> observer) {
                            var result = VerifyAuthenticationChallengeResponse.newBuilder().setUserId(request.getUserId())
                                    .setAuthenticationAttemptId(request.getAuthenticationAttemptId()).setChallengeId(request.getChallengeId())
                                    .setOutcome("123456".equals(request.getProof())
                                            ? AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED
                                            : AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF)
                                    .setVerifiedAt(timestamp(Instant.now().minusMillis(10)))
                                    .setValidUntil(timestamp(Instant.now().plusSeconds(60)))
                                    .setSatisfiedAssurancePolicy(challengePolicies.get(request.getChallengeId())).setFactor(factor.get());
                            reply(observer, result.build());
                        }
                    }).addService(new CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceImplBase() {
                        @Override public void listAccessibleProfiles(ListAccessibleProfilesRequest request,
                                StreamObserver<ListAccessibleProfilesResponse> observer) {
                            reply(observer, ListAccessibleProfilesResponse.newBuilder().addProfiles(AccessibleProfile.newBuilder()
                                    .setProfileId(profileId.toString()).setLegalEntityId(entityId.toString())
                                    .setLegalEntityDisplayName("Test Company").setPositionDisplayName("Accountant")).build());
                        }
                        @Override public void resolveProfileAccess(ResolveProfileAccessRequest request,
                                StreamObserver<ResolveProfileAccessResponse> observer) {
                            boolean allowed = !profileDenied.get() && profileId.toString().equals(request.getProfileId());
                            var result = ResolveProfileAccessResponse.newBuilder().setAllowed(allowed)
                                    .setEvaluatedAt(timestamp(Instant.now()));
                            if (allowed) result.setUserId(request.getUserId()).setProfileId(request.getProfileId())
                                    .setLegalEntityId(entityId.toString()).setPolicyRevision("test-v1");
                            reply(observer, result.build());
                        }
                    }).build().start();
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
        for (String channel : java.util.List.of("mfa", "anti-fraud", "access")) {
            properties.add("spring.grpc.client.channels." + channel + ".address", () -> "localhost:" + dependencies.getPort());
        }
        properties.add("auth.login.enabled", () -> true);
        properties.add("auth.network.trusted-proxy-cidrs", () -> GATEWAY);
        properties.add("auth.risk-events.dispatch-enabled", () -> false);
        properties.add("auth.grpc.activation-callers", () -> "spiffe://obs.test/customer-provisioning");
        properties.add("auth.login.signing-key-id", () -> "client-v2");
        properties.add("auth.login.signing-private-key", () -> signing.key().toString());
        properties.add("auth.login.signing-public-certificate", () -> signing.certificate().toString());
        properties.add("auth.login.verification-certificates[client-v1]", () -> tls.denied.certificate().toString());
        properties.add("auth.login.reference-keys.v1", () -> Base64.getEncoder().encodeToString(new byte[32]));
        properties.add("management.otlp.metrics.export.enabled", () -> false);
        properties.add("management.tracing.enabled", () -> false);
    }

    @Autowired ua.obs.auth.audit.AuditTrail auditTrail;
    @Autowired MockMvc http;
    @Autowired JdbcClient jdbc;
    @Autowired IdentityStore identities;
    @Autowired UuidV7Generator ids;
    @Autowired AccessTokenIssuer tokens;
    @Autowired JwtKeyBindings bindings;
    @Autowired LoginProperties loginProperties;
    @Autowired UuidReferenceCodec references;
    @Autowired ActivationService activation;
    @Autowired org.springframework.grpc.server.lifecycle.GrpcServerLifecycle grpcServer;
    @Autowired org.springframework.transaction.PlatformTransactionManager transactions;
    @Autowired ua.obs.auth.domain.OpaqueSecretDigests secretDigests;
    @Autowired ua.obs.auth.login.LoginStore loginStore;
    @Autowired ua.obs.auth.persistence.IdentityAdministrationStore administration;
    @Autowired ua.obs.auth.integration.RiskEventOutbox riskEvents;
    @Autowired ua.obs.auth.integration.RiskEventDispatcher riskEventDispatcher;
    UUID userId;

    @BeforeEach
    void reset() {
        jdbc.sql("TRUNCATE auth.identities CASCADE").update();
        jdbc.sql("TRUNCATE auth.authentication_rate_buckets").update();
        jdbc.sql("TRUNCATE auth.risk_event_outbox, auth.audit_outbox").update();
        reportedOutcomes.clear();
        reportedEvents.clear();
        nextEventFailure.set(null);
        riskDenied.set(false);
        profileDenied.set(false);
        riskCalls.set(0);
        factor.set(AuthenticationFactor.AUTHENTICATION_FACTOR_TOTP);
        challengePolicies.clear();
        userId = identities.provision("spiffe://obs.test/test", "key", "bank", "customer").userId();
        var grant = activation.issue("spiffe://obs.test/test", IssueActivationGrantRequest.newBuilder().setIdempotencyKey("activate")
                .setUserId(userId.toString()).setLoginIdentifier("customer").build());
        activation.activate(grant.getActivationSecret(), "correct-password", "127.0.0.1");
    }

    @Test
    void activationIsOneTimeAndDoesNotCreateASession() throws Exception {
        UUID pending = identities.provision("spiffe://obs.test/test", "new-identity", "bank", "new-customer").userId();
        var request = IssueActivationGrantRequest.newBuilder().setIdempotencyKey("new-grant")
                .setUserId(pending.toString()).setLoginIdentifier("New.Customer").build();
        var first = activation.issue("spiffe://obs.test/test", request);
        assertThat(activation.issue("spiffe://obs.test/test", request)).isEqualTo(first);
        assertThat(jdbc.sql("SELECT encrypted_secret FROM auth.activation_grants WHERE user_id = :user")
                .param("user", pending).query(String.class).single()).doesNotContain(first.getActivationSecret());
        String body = "{\"activationSecret\":\"" + first.getActivationSecret() + "\",\"password\":\"another-good-password\"}";
        http.perform(post("/api/auth/activate").contentType("application/json").content(body)).andExpect(status().isForbidden());
        http.perform(post("/api/auth/activate").with(csrf()).contentType("application/json").content(body))
                .andExpect(status().isNoContent()).andExpect(header().string("Cache-Control", "no-store"));
        http.perform(post("/api/auth/activate").with(csrf()).contentType("application/json").content(body)).andExpect(status().isUnauthorized());
        assertThat(identities.findIdentityStatus(pending).orElseThrow().name()).endsWith("ACTIVE");
        assertThat(jdbc.sql("SELECT count(*) FROM auth.sessions").query(Long.class).single()).isZero();
        assertThat(jdbc.sql("SELECT password_hash FROM auth.password_credentials WHERE user_id = :user")
                .param("user", pending).query(String.class).single()).doesNotContain("another-good-password");
    }

    @Test
    void activationRejectsExpiredSupersededAndConflictingGrants() {
        UUID pending = identities.provision("spiffe://obs.test/test", "pending", "bank", "pending").userId();
        var firstRequest = IssueActivationGrantRequest.newBuilder().setIdempotencyKey("first")
                .setUserId(pending.toString()).setLoginIdentifier("pending").build();
        var first = activation.issue("spiffe://obs.test/test", firstRequest);
        assertThatThrownBy(() -> activation.issue("spiffe://obs.test/test", firstRequest.toBuilder().setLoginIdentifier("changed").build()))
                .isInstanceOf(io.grpc.StatusRuntimeException.class);
        var second = activation.issue("spiffe://obs.test/test", firstRequest.toBuilder().setIdempotencyKey("second").build());
        assertThatThrownBy(() -> activation.activate(first.getActivationSecret(), "valid-long-password", "127.0.0.1"))
                .isInstanceOf(LoginRejected.class);
        jdbc.sql("UPDATE auth.activation_grants SET expires_at = now() - interval '1 second' WHERE user_id = :user")
                .param("user", pending).update();
        assertThatThrownBy(() -> activation.activate(second.getActivationSecret(), "valid-long-password", "127.0.0.1"))
                .isInstanceOf(LoginRejected.class);
        assertThat(identities.findIdentityStatus(pending).orElseThrow().name()).endsWith("PENDING_ACTIVATION");
    }

    @Test
    void kafkaActivationRecoversOriginalReceiptAfterExpiryConsumptionOrRevocation() throws Exception {
        String caller="spiffe://obs.test/customer-provisioning";
        for (String scenario:java.util.List.of("expired","consumed","revoked")) {
            var id=ua.obs.messaging.ReliableMessages.newId().toString();
            var pending=identities.provision(caller,id,"legacy-dbo",scenario).userId();
            var request=IssueActivationGrantRequest.newBuilder().setIdempotencyKey(id)
                    .setUserId(pending.toString()).setLoginIdentifier("recovery-"+scenario).build();
            // The domain grant is committed; the messaging reply has not been committed yet.
            var original=activation.issueForOnboarding(caller,request);
            ActivationService replayService=activation;
            if (scenario.equals("expired")) {
                var afterExpiry=Clock.fixed(Instant.ofEpochSecond(original.getExpiresAt().getSeconds(),original.getExpiresAt().getNanos()).plusSeconds(1),java.time.ZoneOffset.UTC);
                replayService=new ActivationService(jdbc,transactions,references,secretDigests,ids,afterExpiry,loginStore,riskEvents,java.time.Duration.ofHours(24));
                replayService.setAuditTrail(auditTrail);
            } else if (scenario.equals("consumed")) {
                activation.activate(original.getActivationSecret(),"recovery-valid-password","127.0.0.1");
            } else {
                activation.issue(caller,request.toBuilder().setIdempotencyKey(id+"-supersede").build());
            }
            var replay=replayService;
            assertThatThrownBy(() -> replay.issue(caller,request)).isInstanceOf(io.grpc.StatusRuntimeException.class);
            long grants=jdbc.sql("SELECT count(*) FROM auth.activation_grants").query(Long.class).single();
            long audits=jdbc.sql("SELECT count(*) FROM auth.audit_records").query(Long.class).single();
            var beans=new org.springframework.beans.factory.support.StaticListableBeanFactory(java.util.Map.of("activation",replayService));
            var operations=new ua.obs.auth.grpc.IdentityGrpcEndpoint(identities,Clock.systemUTC(),beans.getBeanProvider(ActivationService.class));
            var permissions=new ua.obs.auth.grpc.WorkloadAccessProperties(java.util.Set.of(),java.util.Set.of(),java.util.Set.of(),java.util.Set.of(caller));
            var adapter=new ua.obs.auth.messaging.OnboardingCommandHandler(operations,permissions,caller);
            var command=new ua.obs.messaging.ReliableMessage(id,ids.nextId().toString(),id,"onboarding","auth","AUTH_ACTIVATION","COMMAND","");
            var recovered=adapter.handle(command,request.toByteArray());
            assertThat(recovered.outcome()).as(scenario).isEqualTo("SUCCESS");
            assertThat(ua.obs.auth.api.v1.IssueActivationGrantResponse.parseFrom(recovered.body())).as(scenario).isEqualTo(original);
            assertThat(adapter.handle(command,request.toByteArray()).body()).isEqualTo(recovered.body());
            assertThat(adapter.handle(command,request.toBuilder().setLoginIdentifier("changed-login").build().toByteArray()).outcome()).isEqualTo("REJECTED");
            assertThat(jdbc.sql("SELECT count(*) FROM auth.activation_grants").query(Long.class).single()).isEqualTo(grants);
            assertThat(jdbc.sql("SELECT count(*) FROM auth.audit_records").query(Long.class).single()).isEqualTo(audits);
        }
    }

    @Test
    void loginReservationsProtectPendingInvitationsAndActivationDoesNotTruncatePasswords() {
        UUID one = identities.provision("spiffe://obs.test/test", "one", "bank", "one").userId();
        UUID two = identities.provision("spiffe://obs.test/test", "two", "bank", "two").userId();
        var request = IssueActivationGrantRequest.newBuilder().setIdempotencyKey("one")
                .setUserId(one.toString()).setLoginIdentifier("reserved").build();
        var grant = activation.issue("spiffe://obs.test/test", request);
        assertThatThrownBy(() -> activation.issue("spiffe://obs.test/test", request.toBuilder().setIdempotencyKey("two").setUserId(two.toString()).build()))
                .isInstanceOf(io.grpc.StatusRuntimeException.class);
        assertThatThrownBy(() -> activation.activate(grant.getActivationSecret(), "і".repeat(40), "127.0.0.1"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> activation.activate(grant.getActivationSecret(), "short", "127.0.0.1"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(identities.findIdentityStatus(one).orElseThrow().name()).endsWith("PENDING_ACTIVATION");
    }

    @Test
    void activationGrantsRequireAllowedMtlsWorkloadAndConcurrentRedemptionHasOneWinner() throws Exception {
        UUID pending = identities.provision("spiffe://obs.test/test", "race", "bank", "race").userId();
        var request = IssueActivationGrantRequest.newBuilder().setIdempotencyKey("race-grant")
                .setUserId(pending.toString()).setLoginIdentifier("race-user").build();
        String secret;
        for (var leaf : java.util.List.of(tls.denied, tls.authorized)) {
            var channel = io.grpc.netty.NettyChannelBuilder.forAddress("localhost", grpcServer.getPort())
                    .sslContext(GrpcSslContexts.forClient().trustManager(tls.caCertificate.toFile())
                            .keyManager(leaf.certificate().toFile(), leaf.key().toFile()).build()).build();
            try {
                var client = ua.obs.auth.api.v1.CustomerIdentityServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
                if (leaf == tls.denied) {
                    assertThatThrownBy(() -> client.issueActivationGrant(request)).isInstanceOfSatisfying(io.grpc.StatusRuntimeException.class,
                            error -> assertThat(error.getStatus().getCode()).isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED));
                } else {
                    var first = client.issueActivationGrant(request);
                    assertThat(client.issueActivationGrant(request)).isEqualTo(first);
                }
            } finally { channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS); }
        }
        secret = activation.issue("spiffe://obs.test/customer-provisioning", request).getActivationSecret();
        try (var executor = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            java.util.concurrent.Callable<Boolean> task = () -> {
                try { activation.activate(secret, "concurrent-long-password", "127.0.0.1"); return true; }
                catch (LoginRejected rejected) { return false; }
            };
            var results = executor.invokeAll(java.util.List.of(task, task));
            assertThat(java.util.List.of(results.get(0).get(), results.get(1).get())).containsExactlyInAnyOrder(true, false);
        }
        assertThat(jdbc.sql("SELECT count(*) FROM auth.password_credentials WHERE user_id = :user")
                .param("user", pending).query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void activationReplayPreservesExpiryWithNanosecondPrecisionClock() {
        UUID pending = identities.provision("spiffe://obs.test/test", "precision", "bank", "precision").userId();
        var preciseClock = Clock.fixed(Instant.now().plusSeconds(5).with(java.time.temporal.ChronoField.NANO_OF_SECOND, 987654321), java.time.ZoneOffset.UTC);
        var precise = new ActivationService(jdbc, transactions, references, secretDigests, ids, preciseClock, loginStore, riskEvents, java.time.Duration.ofHours(24));
        precise.setAuditTrail(auditTrail);
        var request = IssueActivationGrantRequest.newBuilder().setIdempotencyKey("precise")
                .setUserId(pending.toString()).setLoginIdentifier("precision").build();
        var first = precise.issue("spiffe://obs.test/test", request);
        assertThat(precise.issue("spiffe://obs.test/test", request)).isEqualTo(first);
        assertThat(first.getExpiresAt().getNanos() % 1000).isZero();
    }

    @AfterAll
    static void stop() throws Exception {
        dependencies.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        postgres.stop();
        try (var files = java.nio.file.Files.walk(tls.directory)) {
            for (var path : files.sorted(java.util.Comparator.reverseOrder()).toList()) java.nio.file.Files.deleteIfExists(path);
        }
    }

    @Test
    void loginTotpRefreshProfileAndLogoutUseActualGrpcAndPostgresql() throws Exception {
        var issued = loginAndVerify();
        String token = JsonPath.read(issued.getResponse().getContentAsString(), "$.accessToken");
        String cookie = issued.getResponse().getHeader("Set-Cookie");
        assertThat(cookie).contains("HttpOnly", "Secure", "SameSite=Strict");
        assertThat(issued.getResponse().getContentAsString()).doesNotContain("refreshSecret", userId.toString());
        var context = tokens.verify(token, AccessTokenIssuer.PROFILE_AUDIENCE);
        assertThat(context.userId()).isEqualTo(userId);
        assertThat(context.profileId()).isNull();
        String loginAudit = jdbc.sql("SELECT payload FROM auth.audit_outbox WHERE payload::jsonb->>'action'='USER_LOGIN'").query(String.class).single();
        assertThat(JsonPath.<String>read(loginAudit, "$.access.ipAddress")).isEqualTo("127.0.0.1");
        assertThat(loginAudit).doesNotContain("clientId", "203.0.113.14");
        assertThat(loginAudit).contains(userId.toString(), "PASSWORD_TOTP", context.sessionId().toString()).doesNotContain("correct-password", token);

        String profiles = http.perform(get("/api/auth/profiles").param("pageSize", "0").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(profiles).doesNotContain(profileId.toString(), entityId.toString());
        String profile = JsonPath.read(profiles, "$.profiles[0].profileReference");
        String selected = http.perform(post("/api/auth/profiles/select").with(csrf()).header("Authorization", "Bearer " + token)
                .contentType("application/json").content("{\"profileReference\":\"" + profile + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String selection = jdbc.sql("SELECT payload FROM auth.audit_outbox WHERE payload::jsonb->>'action'='PROFILE_ACCESS_ISSUED'")
                .query(String.class).single();
        assertThat(JsonPath.<String>read(selection, "$.access.ipAddress")).isEqualTo("127.0.0.1");
        assertThat(JsonPath.<String>read(selection, "$.clientId")).isEqualTo(entityId.toString());
        String corporateToken = JsonPath.read(selected, "$.accessToken");
        assertThat(tokens.verify(corporateToken, AccessTokenIssuer.CORPORATE_AUDIENCE).profileId()).isEqualTo(profileId);
        assertThatThrownBy(() -> tokens.verify(corporateToken, AccessTokenIssuer.PROFILE_AUDIENCE)).isInstanceOf(LoginRejected.class);
        String secret = cookie.split(";", 2)[0].split("=", 2)[1];
        String refreshed = http.perform(post("/api/auth/refresh").with(csrf()).cookie(new Cookie("__Secure-obs-refresh", secret)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String newToken = JsonPath.read(refreshed, "$.accessToken");
        assertThat(tokens.verify(newToken, AccessTokenIssuer.PROFILE_AUDIENCE).profileId()).isNull();
        http.perform(post("/api/auth/logout").with(csrf()).header("Authorization", "Bearer " + newToken))
                .andExpect(status().isNoContent());
        assertThat(jdbc.sql("SELECT count(*) FROM auth.audit_outbox WHERE payload::jsonb->>'action'='USER_LOGOUT'").query(Long.class).single()).isEqualTo(1);

        http.perform(get("/api/auth/profiles").header("Authorization", "Bearer " + newToken)).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutWithAnExpiredBearerEndsTheCookieSessionInsteadOfLeavingItRestorable() throws Exception {
        var issued = loginAndVerify();
        String secret = refreshSecret(issued);
        var context = tokens.verify(JsonPath.read(issued.getResponse().getContentAsString(), "$.accessToken"),
                AccessTokenIssuer.PROFILE_AUDIENCE);
        var hourAgo = Clock.fixed(Instant.now().minus(java.time.Duration.ofHours(1)), java.time.ZoneOffset.UTC);
        String expired = new AccessTokenIssuer(loginProperties, hourAgo, ids, references)
                .issue(context, Instant.now().plus(java.time.Duration.ofHours(1)));
        assertThatThrownBy(() -> tokens.verify(expired, AccessTokenIssuer.PROFILE_AUDIENCE)).isInstanceOf(LoginRejected.class);

        var response = http.perform(post("/api/auth/logout").with(csrf()).header("Authorization", "Bearer " + expired)
                        .cookie(new Cookie("__Secure-obs-refresh", secret)))
                .andExpect(status().isNoContent()).andReturn().getResponse();

        assertThat(response.getHeader("Set-Cookie")).startsWith("__Secure-obs-refresh=;").contains("Max-Age=0", "Path=/api/auth");
        assertThat(sessionStatus(context.sessionId())).isEqualTo("REVOKED");
        assertThat(jdbc.sql("SELECT count(*) FROM auth.audit_outbox WHERE payload::jsonb->>'action'='USER_LOGOUT'").query(Long.class).single()).isEqualTo(1);
        http.perform(post("/api/auth/refresh").with(csrf()).cookie(new Cookie("__Secure-obs-refresh", secret)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutOfAnOlderSessionKeepsTheCookieOfANewerSignIn() throws Exception {
        String older = JsonPath.read(loginAndVerify().getResponse().getContentAsString(), "$.accessToken");
        String newerSecret = refreshSecret(loginAndVerify());

        var response = http.perform(post("/api/auth/logout").with(csrf()).header("Authorization", "Bearer " + older)
                        .cookie(new Cookie("__Secure-obs-refresh", newerSecret)))
                .andExpect(status().isNoContent()).andReturn().getResponse();

        assertThat(response.getHeader("Set-Cookie")).isNull();
        assertThat(sessionStatus(tokens.verify(older, AccessTokenIssuer.PROFILE_AUDIENCE).sessionId())).isEqualTo("REVOKED");
        http.perform(post("/api/auth/refresh").with(csrf()).cookie(new Cookie("__Secure-obs-refresh", newerSecret)))
                .andExpect(status().isOk());
    }

    @Test
    void logoutClearsTheCookieWithoutCredentialsAndEvenWhenRevocationFails() throws Exception {
        http.perform(post("/api/auth/logout").with(csrf())).andExpect(status().isNoContent())
                .andExpect(header().string("Set-Cookie", org.hamcrest.Matchers.containsString("Max-Age=0")));

        String secret = refreshSecret(loginAndVerify());
        jdbc.sql("ALTER TABLE auth.refresh_tokens RENAME TO refresh_tokens_unavailable").update();
        try {
            http.perform(post("/api/auth/logout").with(csrf()).cookie(new Cookie("__Secure-obs-refresh", secret)))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(header().string("Set-Cookie", org.hamcrest.Matchers.containsString("Max-Age=0")));
        } finally {
            jdbc.sql("ALTER TABLE auth.refresh_tokens_unavailable RENAME TO refresh_tokens").update();
        }
    }

    private static String refreshSecret(org.springframework.test.web.servlet.MvcResult issued) {
        return issued.getResponse().getHeader("Set-Cookie").split(";", 2)[0].split("=", 2)[1];
    }

    private String sessionStatus(UUID sessionId) {
        return jdbc.sql("SELECT status FROM auth.sessions WHERE id = :id").param("id", sessionId).query(String.class).single();
    }

    @Test
    void customersBehindTheGatewayHaveTheirOwnAddressInLimitsRiskAndAudit() throws Exception {
        for (int customer = 1; customer <= 25; customer++) {
            loginThrough(GATEWAY, "203.0.113." + customer, "unknown-" + customer, "wrong").andExpect(status().isUnauthorized());
        }
        // One exhausted address stops only itself.
        for (int attempt = 0; attempt < 20; attempt++) loginStore.addressAllowed("login-ip", "198.51.100.7", 20);
        loginThrough(GATEWAY, "198.51.100.7", "customer", "correct-password").andExpect(status().isTooManyRequests());
        String body = loginThrough(GATEWAY, "198.51.100.8", "customer", "correct-password")
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(riskAddress.get()).isEqualTo("198.51.100.8");
        http.perform(post("/api/auth/mfa/verify").with(csrf()).with(peer(GATEWAY)).header("X-Forwarded-For", "198.51.100.8")
                .contentType("application/json").content("{\"attemptReference\":\"" + JsonPath.read(body, "$.attemptReference")
                        + "\",\"proof\":\"123456\",\"requestId\":\"" + UUID.randomUUID() + "\"}")).andExpect(status().isOk());
        String audit = jdbc.sql("SELECT payload FROM auth.audit_outbox WHERE payload::jsonb->>'action'='USER_LOGIN' "
                + "AND payload::jsonb->>'outcome'='AUDIT_OUTCOME_SUCCESS'").query(String.class).single();
        assertThat(JsonPath.<String>read(audit, "$.access.ipAddress")).isEqualTo("198.51.100.8");
    }

    @Test
    void forwardedAddressIsIgnoredFromStrangersAndRequiredFromTheGateway() throws Exception {
        loginThrough("198.51.100.9", "203.0.113.50", "customer", "correct-password").andExpect(status().isOk());
        assertThat(riskAddress.get()).isEqualTo("198.51.100.9");
        loginThrough(GATEWAY, "not-an-address", "customer", "correct-password").andExpect(status().isBadRequest());
        assertThat(riskCalls.get()).isEqualTo(1);
    }

    @Test
    void smsOtpUsesTheSameMandatoryMfaWorkflow() throws Exception {
        factor.set(AuthenticationFactor.AUTHENTICATION_FACTOR_SMS_OTP);
        assertThat(loginAndVerify().getResponse().getContentAsString()).contains("accessToken");
        assertThat(jdbc.sql("SELECT count(*) FROM auth.sessions").query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void loginRejectsWrongPasswordUnknownIdentityAndRiskDenial() throws Exception {
        http.perform(post("/api/auth/login").with(csrf()).contentType("application/json")
                .content("{\"identifier\":\"customer\",\"password\":\"wrong\"}")).andExpect(status().isUnauthorized());
        http.perform(post("/api/auth/login").with(csrf()).contentType("application/json")
                .content("{\"identifier\":\"unknown\",\"password\":\"wrong\"}")).andExpect(status().isUnauthorized());
        assertThat(riskCalls.get()).isZero();
        var rejected = jdbc.sql("SELECT payload FROM auth.audit_outbox WHERE payload::jsonb->>'action'='USER_LOGIN'").query(String.class).list();
        assertThat(rejected).hasSize(2).allSatisfy(payload -> assertThat(payload).contains("AUDIT_ACTOR_TYPE_ANONYMOUS", "AUDIT_OUTCOME_DENIED", "INVALID_CREDENTIALS").doesNotContain("customer", "unknown", "wrong"));
        riskDenied.set(true);
        http.perform(post("/api/auth/login").with(csrf()).contentType("application/json")
                .content("{\"identifier\":\"customer\",\"password\":\"correct-password\"}")).andExpect(status().isUnauthorized());
        assertThat(jdbc.sql("SELECT count(*) FROM auth.sessions").query(Long.class).single()).isZero();
    }

    @Test
    void incorrectOtpCannotCreateSessionAndCompletedAttemptCannotBeReused() throws Exception {
        String attempt = beginLogin();
        verify(attempt, "000000").andExpect(status().isUnauthorized());
        assertThat(jdbc.sql("SELECT count(*) FROM auth.sessions").query(Long.class).single()).isZero();
        verify(attempt, "123456").andExpect(status().isOk());
        verify(attempt, "123456").andExpect(status().isUnauthorized());
        assertThat(jdbc.sql("SELECT count(*) FROM auth.sessions").query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void pendingMfaCannotSurviveBankBlockAndUnblock() throws Exception {
        String pending = beginLogin();
        var identity = administration.get(userId.toString());
        var block = ua.obs.auth.api.v1.SetIdentityStatusRequest.newBuilder().setIdempotencyKey("bank-block")
                .setUserId(userId.toString()).setExpectedSecurityVersion(identity.getSecurityVersion())
                .setStatus(ua.obs.auth.api.v1.IdentityStatus.IDENTITY_STATUS_BLOCKED).setActorEmployeeId(UUID.randomUUID().toString()).build();
        var blocked = administration.setStatus("spiffe://obs.test/backoffice", block);
        administration.setStatus("spiffe://obs.test/backoffice", block.toBuilder().setIdempotencyKey("bank-unblock")
                .setExpectedSecurityVersion(blocked.getSecurityVersion()).setStatus(ua.obs.auth.api.v1.IdentityStatus.IDENTITY_STATUS_ACTIVE).build());
        verify(pending, "123456").andExpect(status().isUnauthorized());
        assertThat(jdbc.sql("SELECT count(*) FROM auth.sessions").query(Long.class).single()).isZero();
        verify(beginLogin(), "123456").andExpect(status().isOk());
    }

    @Test
    void secondFactorOutcomesAndSecurityChangesReachAntiFraudThroughTheOutbox() throws Exception {
        String attempt = beginLogin();
        verify(attempt, "000000").andExpect(status().isUnauthorized());
        verify(attempt, "123456").andExpect(status().isOk());
        var identity = administration.get(userId.toString());
        administration.setStatus("spiffe://obs.test/backoffice", ua.obs.auth.api.v1.SetIdentityStatusRequest.newBuilder()
                .setIdempotencyKey("bank-block").setUserId(userId.toString()).setExpectedSecurityVersion(identity.getSecurityVersion())
                .setStatus(ua.obs.auth.api.v1.IdentityStatus.IDENTITY_STATUS_BLOCKED).setActorEmployeeId(UUID.randomUUID().toString()).build());
        assertThat(reportedOutcomes).isEmpty();

        assertThat(riskEventDispatcher.dispatchDue()).isEqualTo(4);
        UUID decision = jdbc.sql("SELECT risk_decision_id FROM auth.authentication_attempts").query(UUID.class).single();
        assertThat(reportedOutcomes).extracting(ReportAuthenticationOutcomeRequest::getOutcome).containsExactly(
                AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_REJECTED, AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_VERIFIED);
        assertThat(reportedOutcomes).allSatisfy(outcome -> {
            assertThat(outcome.getDecisionId()).isEqualTo(decision.toString());
            assertThat(outcome.getUserId()).isEqualTo(userId.toString());
            assertThat(outcome.getIdempotencyKey()).isNotBlank();
        });
        assertThat(reportedEvents).extracting(RecordSecurityEventRequest::getType).containsExactly(
                SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET, SecurityEventType.SECURITY_EVENT_TYPE_IDENTITY_BLOCKED);
        assertThat(reportedEvents).allSatisfy(event -> assertThat(event.getUserId()).isEqualTo(userId.toString()));
        assertThat(riskEventDispatcher.dispatchDue()).isZero();
        assertThat(jdbc.sql("SELECT count(*) FROM auth.risk_event_outbox WHERE delivered_at IS NULL").query(Long.class).single()).isZero();
    }

    @Test
    void outboxRetriesUnavailableAntiFraudAndParksRejectedEvents() {
        nextEventFailure.set(io.grpc.Status.UNAVAILABLE);
        assertThat(riskEventDispatcher.dispatchDue()).isZero();
        assertThat(jdbc.sql("SELECT attempts || ' ' || last_error FROM auth.risk_event_outbox").query(String.class).single()).isEqualTo("1 UNAVAILABLE");
        assertThat(riskEventDispatcher.dispatchDue()).isZero();
        jdbc.sql("UPDATE auth.risk_event_outbox SET next_attempt_at = now() - interval '1 second'").update();
        assertThat(riskEventDispatcher.dispatchDue()).isEqualTo(1);
        assertThat(reportedEvents).hasSize(1);

        riskEvents.securityEvent(userId, SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET);
        nextEventFailure.set(io.grpc.Status.INVALID_ARGUMENT);
        assertThat(riskEventDispatcher.dispatchDue()).isZero();
        assertThat(jdbc.sql("SELECT last_error FROM auth.risk_event_outbox WHERE failed_at IS NOT NULL").query(String.class).single())
                .isEqualTo("INVALID_ARGUMENT");
        assertThat(riskEventDispatcher.dispatchDue()).isZero();
    }

    @Test
    void blockedProfileCannotBeSelectedAndMutationRequiresCsrf() throws Exception {
        String token = JsonPath.read(loginAndVerify().getResponse().getContentAsString(), "$.accessToken");
        profileDenied.set(true);
        http.perform(post("/api/auth/profiles/select").with(csrf()).header("Authorization", "Bearer " + token)
                .contentType("application/json").content("{\"profileReference\":\"" + references.encode(profileId, "profile") + "\"}"))
                .andExpect(status().isForbidden());
        http.perform(post("/api/auth/refresh")).andExpect(status().isForbidden());
    }

    @Test
    void bothJwksEndpointsExposeTheSamePublicOverlap() throws Exception {
        for (String path : java.util.List.of("/api/auth/jwks", "/.well-known/jwks.json")) {
            http.perform(get(path)).andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("max-age=60")))
                    .andExpect(jsonPath("$.keys.length()").value(2))
                    .andExpect(jsonPath("$.keys[0].kid").value("client-v1"))
                    .andExpect(jsonPath("$.keys[0].alg").value("RS256"))
                    .andExpect(jsonPath("$.keys[1].kid").value("client-v2"))
                    .andExpect(jsonPath("$.keys[1].alg").value("ES384"))
                    .andExpect(jsonPath("$.keys[1].crv").value("P-384"))
                    .andExpect(jsonPath("$.keys[*].d").doesNotExist());
        }
    }

    @Test
    void startupBindsKidsAcrossReplicasAndRejectsReassignmentAtomically() throws Exception {
        String issuer = loginProperties.issuer();
        var keys = JWKSet.parse(tokens.publicKeys());
        var rsa = keys.getKeyByKeyId("client-v1").toRSAKey();
        var ec = keys.getKeyByKeyId("client-v2").toECKey();
        assertThat(jdbc.sql("SELECT jwk_sha256 FROM auth.jwt_key_bindings WHERE issuer=:issuer AND kid='client-v2'")
                .param("issuer", issuer).query(String.class).single()).isEqualTo(ec.computeThumbprint().toString());
        bindings.register(issuer, keys);
        var added = new ECKey.Builder(ec).keyID("added").build();
        var reassigned = new RSAKey.Builder(rsa).keyID("client-v2").build();
        assertThatThrownBy(() -> bindings.register(issuer, new JWKSet(java.util.List.of(added, reassigned))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("already bound");
        assertThat(jdbc.sql("SELECT count(*) FROM auth.jwt_key_bindings WHERE issuer=:issuer")
                .param("issuer", issuer).query(Long.class).single()).isEqualTo(2);
        bindings.register(issuer, keys);
    }

    private org.springframework.test.web.servlet.MvcResult loginAndVerify() throws Exception {
        return verify(beginLogin(), "123456").andExpect(status().isOk()).andReturn();
    }

    private org.springframework.test.web.servlet.ResultActions loginThrough(String peer, String forwardedFor,
            String identifier, String password) throws Exception {
        return http.perform(post("/api/auth/login").with(csrf()).with(peer(peer)).header("X-Forwarded-For", forwardedFor)
                .contentType("application/json")
                .content("{\"identifier\":\"" + identifier + "\",\"password\":\"" + password + "\"}"));
    }

    private static org.springframework.test.web.servlet.request.RequestPostProcessor peer(String address) {
        return request -> { request.setRemoteAddr(address); return request; };
    }

    private String beginLogin() throws Exception {
        String body = http.perform(post("/api/auth/login").with(csrf()).contentType("application/json")
                .content("{\"identifier\":\"customer\",\"password\":\"correct-password\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.attemptReference");
    }

    private org.springframework.test.web.servlet.ResultActions verify(String reference, String proof) throws Exception {
        return http.perform(post("/api/auth/mfa/verify").with(csrf()).header("X-Forwarded-For", "203.0.113.14")
                .contentType("application/json")
                .content("{\"attemptReference\":\"" + reference + "\",\"proof\":\"" + proof
                        + "\",\"requestId\":\"" + UUID.randomUUID() + "\"}"));
    }

    private static Timestamp timestamp(Instant instant) {
        return Timestamp.newBuilder().setSeconds(instant.getEpochSecond()).setNanos(instant.getNano()).build();
    }

    private static <T> void reply(StreamObserver<T> observer, T value) {
        observer.onNext(value);
        observer.onCompleted();
    }
}
