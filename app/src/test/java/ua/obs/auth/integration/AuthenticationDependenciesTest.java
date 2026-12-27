package ua.obs.auth.integration;

import static org.assertj.core.api.Assertions.*;
import com.google.protobuf.Timestamp;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.api.v1.*;
import ua.obs.mfa.api.v1.*;
import ua.obs.access.api.v1.*;

class AuthenticationDependenciesTest {
    static final Instant NOW = Instant.parse("2026-10-03T12:00:00Z");
    static final String USER_ID = "019fbd93-f800-7000-8000-000000000001";
    static final String PROFILE_ID = "019fbd93-f800-7000-8000-000000000002";
    static final String ENTITY_ID = "019fbd93-f800-7000-8000-000000000003";
    final AtomicReference<AssessAuthenticationRiskResponse> riskReply = new AtomicReference<>();
    final AtomicReference<VerifyAuthenticationChallengeResponse> mfaReply = new AtomicReference<>();
    final AtomicReference<ResolveProfileAccessResponse> profileReply = new AtomicReference<>();
    final AtomicReference<ListAccessibleProfilesResponse> profilesReply = new AtomicReference<>();
    Server server;
    ManagedChannel channel;
    AuthenticationDependencies dependencies;

    @BeforeEach
    void start() throws Exception {
        String name = InProcessServerBuilder.generateName();
        server = InProcessServerBuilder.forName(name).directExecutor()
                .addService(new AuthenticationRiskServiceGrpc.AuthenticationRiskServiceImplBase() {
                    @Override
                    public void assessAuthenticationRisk(AssessAuthenticationRiskRequest request,
                            StreamObserver<AssessAuthenticationRiskResponse> observer) {
                        var reply = riskReply.get();
                        if (reply != null) {
                            observer.onNext(reply);
                            observer.onCompleted();
                        }
                    }
                }).addService(new AuthenticationChallengeServiceGrpc.AuthenticationChallengeServiceImplBase() {
                    @Override
                    public void verifyAuthenticationChallenge(VerifyAuthenticationChallengeRequest request,
                            StreamObserver<VerifyAuthenticationChallengeResponse> observer) {
                        observer.onNext(mfaReply.get());
                        observer.onCompleted();
                    }
                }).addService(new CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceImplBase() {
                    @Override
                    public void listAccessibleProfiles(ListAccessibleProfilesRequest request,
                            StreamObserver<ListAccessibleProfilesResponse> observer) {
                        observer.onNext(profilesReply.get());
                        observer.onCompleted();
                    }

                    @Override
                    public void resolveProfileAccess(ResolveProfileAccessRequest request,
                            StreamObserver<ResolveProfileAccessResponse> observer) {
                        observer.onNext(profileReply.get());
                        observer.onCompleted();
                    }
                }).build().start();
        channel = InProcessChannelBuilder.forName(name).directExecutor().build();
        dependencies = new AuthenticationDependencies(AuthenticationChallengeServiceGrpc.newBlockingStub(channel),
                AuthenticationRiskServiceGrpc.newBlockingStub(channel), CorporateProfileAccessServiceGrpc.newBlockingStub(channel),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @AfterEach
    void stop() throws Exception {
        channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    @Test
    void riskDecisionForAnotherAttemptCannotAuthorizeLogin() {
        riskReply.set(AssessAuthenticationRiskResponse.newBuilder().setUserId("user")
                .setAuthenticationAttemptId("another-attempt").setDecisionId("decision")
                .setDecision(AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_ALLOW)
                .setValidUntil(timestamp(NOW.plusSeconds(60))).build());
        assertThatThrownBy(() -> dependencies.assessRisk(riskRequest(), Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
    }

    @Test
    void expiredDecisionCannotAuthorizeLogin() {
        riskReply.set(AssessAuthenticationRiskResponse.newBuilder().setUserId("user")
                .setAuthenticationAttemptId("attempt").setDecisionId("decision")
                .setDecision(AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_ALLOW)
                .setValidUntil(timestamp(NOW)).build());
        assertThatThrownBy(() -> dependencies.assessRisk(riskRequest(), Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
    }

    @Test
    void timeoutPropagatesInsteadOfAllowingLogin() {
        assertThatThrownBy(() -> dependencies.assessRisk(riskRequest(), Duration.ofMillis(20)))
                .isInstanceOfSatisfying(StatusRuntimeException.class,
                        ex -> assertThat(ex.getStatus().getCode()).isEqualTo(Status.Code.DEADLINE_EXCEEDED));
    }

    @Test
    void verificationWithWrongPolicyIsRejected() {
        mfaReply.set(verifiedMfa().setSatisfiedAssurancePolicy("weaker-policy").build());
        assertThatThrownBy(() -> dependencies.verifyChallenge(mfaRequest(), "required-policy", Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
    }

    @Test
    void verificationWithMatchingBindingAndPolicyIsAccepted() {
        mfaReply.set(verifiedMfa().setSatisfiedAssurancePolicy("required-policy").build());
        assertThat(dependencies.verifyChallenge(mfaRequest(), "required-policy", Duration.ofSeconds(1)).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED);
    }

    @Test
    void allowedProfileForDifferentUserIsRejected() {
        profileReply.set(allowedProfile().setUserId("different-user").build());
        assertThatThrownBy(() -> dependencies.resolveProfile(profileRequest(), Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
    }

    @Test
    void allowedProfileRequiresMatchingProfileAndCanonicalV7Entity() {
        for (var invalid : List.of(
                allowedProfile().setProfileId(USER_ID).build(),
                allowedProfile().clearUserId().build(),
                allowedProfile().clearProfileId().build(),
                allowedProfile().setLegalEntityId("company").build(),
                allowedProfile().setLegalEntityId("019fbd93-f800-4000-8000-000000000003").build(),
                allowedProfile().setLegalEntityId(ENTITY_ID.toUpperCase()).build(),
                allowedProfile().clearPolicyRevision().build(),
                allowedProfile().setPolicyRevision("r".repeat(129)).build())) {
            profileReply.set(invalid);
            assertThatThrownBy(() -> dependencies.resolveProfile(profileRequest(), Duration.ofSeconds(1)))
                    .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
        }
    }

    @Test
    void profileDecisionCannotUseMalformedStaleOrFutureEvaluation() {
        for (var invalid : List.of(
                allowedProfile().clearEvaluatedAt().build(),
                allowedProfile().setEvaluatedAt(timestamp(NOW.minusSeconds(31))).build(),
                allowedProfile().setEvaluatedAt(timestamp(NOW.plusSeconds(6))).build(),
                allowedProfile().setEvaluatedAt(Timestamp.newBuilder().setSeconds(253402300800L)).build(),
                allowedProfile().setEvaluatedAt(Timestamp.newBuilder().setSeconds(NOW.getEpochSecond()).setNanos(-1)).build(),
                allowedProfile().setEvaluatedAt(Timestamp.newBuilder().setSeconds(NOW.getEpochSecond()).setNanos(1000000000)).build())) {
            profileReply.set(invalid);
            assertThatThrownBy(() -> dependencies.resolveProfile(profileRequest(), Duration.ofSeconds(1)))
                    .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
        }
    }

    @Test
    void recentAllowedDecisionAndAnonymousDenialAreAccepted() {
        for (Instant evaluation : List.of(NOW.minusSeconds(30), NOW, NOW.plusSeconds(5))) {
            profileReply.set(allowedProfile().setEvaluatedAt(timestamp(evaluation)).build());
            assertThat(dependencies.resolveProfile(profileRequest(), Duration.ofSeconds(1)).getAllowed()).isTrue();
        }
        profileReply.set(ResolveProfileAccessResponse.newBuilder().setEvaluatedAt(timestamp(NOW)).build());
        assertThat(dependencies.resolveProfile(profileRequest(), Duration.ofSeconds(1)).getAllowed()).isFalse();
    }

    @Test
    void denialStillRequiresFreshEvaluationAndCannotEchoAnotherRequest() {
        for (var invalid : List.of(
                ResolveProfileAccessResponse.newBuilder().build(),
                ResolveProfileAccessResponse.newBuilder().setEvaluatedAt(timestamp(NOW.minusSeconds(31))).build(),
                ResolveProfileAccessResponse.newBuilder().setEvaluatedAt(timestamp(NOW)).setUserId(PROFILE_ID).build(),
                ResolveProfileAccessResponse.newBuilder().setEvaluatedAt(timestamp(NOW)).setProfileId(USER_ID).build())) {
            profileReply.set(invalid);
            assertThatThrownBy(() -> dependencies.resolveProfile(profileRequest(), Duration.ofSeconds(1)))
                    .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
        }
    }

    @Test
    void defaultPageSizeAllowsFiftyProfilesAndExplicitSizeAllowsOneHundred() {
        profilesReply.set(profilePage(50));
        assertThat(dependencies.listProfiles(profilesRequest(0), Duration.ofSeconds(1)).getProfilesCount()).isEqualTo(50);
        profilesReply.set(profilePage(100));
        assertThat(dependencies.listProfiles(profilesRequest(100), Duration.ofSeconds(1)).getProfilesCount()).isEqualTo(100);
    }

    @Test
    void oversizedPagesAndCursorsAreRejected() {
        profilesReply.set(profilePage(51));
        assertThatThrownBy(() -> dependencies.listProfiles(profilesRequest(0), Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
        profilesReply.set(profilePage(2));
        assertThatThrownBy(() -> dependencies.listProfiles(profilesRequest(1), Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
        profilesReply.set(profilePage(1).toBuilder().setNextPageToken("c".repeat(2049)).build());
        assertThatThrownBy(() -> dependencies.listProfiles(profilesRequest(50), Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
        profilesReply.set(profilePage(1).toBuilder().setNextPageToken("c".repeat(2048)).build());
        assertThat(dependencies.listProfiles(profilesRequest(50), Duration.ofSeconds(1)).getNextPageToken()).hasSize(2048);
    }

    @Test
    void malformedProfileIdentifiersNamesAndDuplicatesAreRejected() {
        for (var invalid : List.of(
                accessibleProfile().setProfileId("bad-id").build(),
                accessibleProfile().setProfileId("019fbd93-f800-4000-8000-000000000002").build(),
                accessibleProfile().setLegalEntityId("company").build(),
                accessibleProfile().setLegalEntityDisplayName(" ").build(),
                accessibleProfile().setLegalEntityDisplayName("n".repeat(256)).build(),
                accessibleProfile().setPositionDisplayName("p".repeat(256)).build(),
                accessibleProfile().setPositionDisplayName("bad\0position").build())) {
            profilesReply.set(ListAccessibleProfilesResponse.newBuilder().addProfiles(invalid).build());
            assertThatThrownBy(() -> dependencies.listProfiles(profilesRequest(50), Duration.ofSeconds(1)))
                    .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
        }
        profilesReply.set(ListAccessibleProfilesResponse.newBuilder().addProfiles(accessibleProfile())
                .addProfiles(accessibleProfile()).build());
        assertThatThrownBy(() -> dependencies.listProfiles(profilesRequest(50), Duration.ofSeconds(1)))
                .isInstanceOf(AuthenticationDependencies.DependencyProtocolException.class);
    }

    @Test
    void invalidPaginationIsRejectedBeforeRpc() {
        for (int pageSize : List.of(-1, 101)) {
            assertThatThrownBy(() -> dependencies.listProfiles(profilesRequest(pageSize), Duration.ofSeconds(1)))
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> dependencies.listProfiles(profilesRequest(50).toBuilder()
                .setPageToken("c".repeat(2049)).build(), Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static ResolveProfileAccessRequest profileRequest() {
        return ResolveProfileAccessRequest.newBuilder().setUserId(USER_ID).setProfileId(PROFILE_ID).build();
    }

    private static ResolveProfileAccessResponse.Builder allowedProfile() {
        return ResolveProfileAccessResponse.newBuilder().setAllowed(true).setUserId(USER_ID).setProfileId(PROFILE_ID)
                .setLegalEntityId(ENTITY_ID).setEvaluatedAt(timestamp(NOW)).setPolicyRevision("revision");
    }

    private static ListAccessibleProfilesRequest profilesRequest(int pageSize) {
        return ListAccessibleProfilesRequest.newBuilder().setUserId(USER_ID).setPageSize(pageSize).build();
    }

    private static AccessibleProfile.Builder accessibleProfile() {
        return AccessibleProfile.newBuilder().setProfileId(PROFILE_ID).setLegalEntityId(ENTITY_ID)
                .setLegalEntityDisplayName("Test Company").setPositionDisplayName("Accountant");
    }

    private static ListAccessibleProfilesResponse profilePage(int count) {
        var page = ListAccessibleProfilesResponse.newBuilder();
        for (int index = 0; index < count; index++) {
            page.addProfiles(accessibleProfile().setProfileId("019fbd93-f800-7000-8000-%012d".formatted(index)));
        }
        return page.build();
    }

    private static AssessAuthenticationRiskRequest riskRequest() {
        return AssessAuthenticationRiskRequest.newBuilder().setUserId("user").setAuthenticationAttemptId("attempt").build();
    }

    private static VerifyAuthenticationChallengeRequest mfaRequest() {
        return VerifyAuthenticationChallengeRequest.newBuilder().setUserId("user").setAuthenticationAttemptId("attempt")
                .setChallengeId("challenge").setIdempotencyKey("verification").setProof("sensitive-proof").build();
    }

    private static VerifyAuthenticationChallengeResponse.Builder verifiedMfa() {
        return VerifyAuthenticationChallengeResponse.newBuilder().setUserId("user").setAuthenticationAttemptId("attempt")
                .setChallengeId("challenge").setOutcome(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED)
                .setVerifiedAt(timestamp(NOW.minusSeconds(1))).setValidUntil(timestamp(NOW.plusSeconds(60)))
                .setFactor(AuthenticationFactor.AUTHENTICATION_FACTOR_TOTP);
    }

    private static Timestamp timestamp(Instant instant) {
        return Timestamp.newBuilder().setSeconds(instant.getEpochSecond()).setNanos(instant.getNano()).build();
    }
}
