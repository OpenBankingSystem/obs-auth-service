package ua.obs.auth.integration;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.springframework.stereotype.Component;
import ua.obs.mfa.api.v1.*;
import ua.obs.antifraud.api.v1.*;
import ua.obs.access.api.v1.*;

@Component
public class AuthenticationDependencies {
    private final AuthenticationChallengeServiceGrpc.AuthenticationChallengeServiceBlockingStub mfa;
    private final AuthenticationRiskServiceGrpc.AuthenticationRiskServiceBlockingStub risk;
    private final CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceBlockingStub access;
    private final Clock clock;

    public AuthenticationDependencies(AuthenticationChallengeServiceGrpc.AuthenticationChallengeServiceBlockingStub mfa,
            AuthenticationRiskServiceGrpc.AuthenticationRiskServiceBlockingStub risk,
            CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceBlockingStub access, Clock clock) {
        this.mfa = mfa;
        this.risk = risk;
        this.access = access;
        this.clock = clock;
    }

    public AssessAuthenticationRiskResponse assessRisk(AssessAuthenticationRiskRequest request, Duration budget) {
        var result = risk.withDeadlineAfter(deadlineMillis(budget), TimeUnit.MILLISECONDS).assessAuthenticationRisk(request);
        if (!request.getUserId().equals(result.getUserId())
                || !request.getAuthenticationAttemptId().equals(result.getAuthenticationAttemptId())
                || result.getDecisionId().isBlank() || !result.hasValidUntil()
                || !future(result.getValidUntil())
                || result.getDecision() == AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_UNSPECIFIED
                || result.getDecision() == AuthenticationRiskDecision.UNRECOGNIZED
                || (result.getDecision() == AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_STEP_UP
                    && result.getRequiredAssurancePolicy().isBlank())) {
            throw new DependencyProtocolException();
        }
        return result;
    }

    public BeginAuthenticationChallengeResponse beginChallenge(BeginAuthenticationChallengeRequest request, Duration budget) {
        var result = mfa.withDeadlineAfter(deadlineMillis(budget), TimeUnit.MILLISECONDS).beginAuthenticationChallenge(request);
        if (result.getChallengeId().isBlank() || !result.hasExpiresAt() || !future(result.getExpiresAt())
                || !request.hasAttemptExpiresAt()
                || instant(result.getExpiresAt()).isAfter(instant(request.getAttemptExpiresAt()))
                || result.getFactor() == AuthenticationFactor.AUTHENTICATION_FACTOR_UNSPECIFIED
                || result.getFactor() == AuthenticationFactor.UNRECOGNIZED) {
            throw new DependencyProtocolException();
        }
        return result;
    }

    public VerifyAuthenticationChallengeResponse verifyChallenge(VerifyAuthenticationChallengeRequest request,
            String expectedPolicy, Duration budget) {
        var result = mfa.withDeadlineAfter(deadlineMillis(budget), TimeUnit.MILLISECONDS).verifyAuthenticationChallenge(request);
        if (!request.getUserId().equals(result.getUserId())
                || !request.getAuthenticationAttemptId().equals(result.getAuthenticationAttemptId())
                || !request.getChallengeId().equals(result.getChallengeId())
                || result.getOutcome() == AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_UNSPECIFIED
                || result.getOutcome() == AuthenticationVerificationOutcome.UNRECOGNIZED) {
            throw new DependencyProtocolException();
        }
        if (result.getOutcome() == AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED
                && (!result.hasVerifiedAt() || !result.hasValidUntil() || !future(result.getValidUntil())
                    || instant(result.getVerifiedAt()).isAfter(clock.instant())
                    || !instant(result.getVerifiedAt()).isBefore(instant(result.getValidUntil()))
                    || expectedPolicy == null || expectedPolicy.isBlank()
                    || !expectedPolicy.equals(result.getSatisfiedAssurancePolicy())
                    || result.getFactor() == AuthenticationFactor.AUTHENTICATION_FACTOR_UNSPECIFIED
                    || result.getFactor() == AuthenticationFactor.UNRECOGNIZED)) {
            throw new DependencyProtocolException();
        }
        return result;
    }

    public ResolveProfileAccessResponse resolveProfile(ResolveProfileAccessRequest request, Duration budget) {
        var result = access.withDeadlineAfter(deadlineMillis(budget), TimeUnit.MILLISECONDS).resolveProfileAccess(request);
        if (!result.hasEvaluatedAt() || !recent(result.getEvaluatedAt())
                || (!result.getUserId().isEmpty() && !request.getUserId().equals(result.getUserId()))
                || (!result.getProfileId().isEmpty() && !request.getProfileId().equals(result.getProfileId()))) {
            throw new DependencyProtocolException();
        }
        if (result.getAllowed() && (!request.getUserId().equals(result.getUserId())
                || !request.getProfileId().equals(result.getProfileId()) || !uuidV7(result.getLegalEntityId())
                || !requiredText(result.getPolicyRevision(), 128))) {
            throw new DependencyProtocolException();
        }
        return result;
    }

    public ListAccessibleProfilesResponse listProfiles(ListAccessibleProfilesRequest request, Duration budget) {
        int pageSize = request.getPageSize() == 0 ? 50 : request.getPageSize();
        if (pageSize < 1 || pageSize > 100 || request.getPageToken().length() > 2048) {
            throw new IllegalArgumentException("Invalid profile pagination");
        }
        var result = access.withDeadlineAfter(deadlineMillis(budget), TimeUnit.MILLISECONDS).listAccessibleProfiles(request);
        if (result.getProfilesCount() > pageSize || result.getNextPageToken().length() > 2048
                || result.getNextPageToken().indexOf('\0') >= 0) {
            throw new DependencyProtocolException();
        }
        var profileIds = new HashSet<String>();
        for (var profile : result.getProfilesList()) {
            if (!uuidV7(profile.getProfileId()) || !uuidV7(profile.getLegalEntityId())
                    || !profileIds.add(profile.getProfileId())
                    || !requiredText(profile.getLegalEntityDisplayName(), 255)
                    || !boundedText(profile.getPositionDisplayName(), 255)) {
                throw new DependencyProtocolException();
            }
        }
        return result;
    }

    private boolean recent(com.google.protobuf.Timestamp timestamp) {
        Instant evaluatedAt = instant(timestamp);
        Instant now = clock.instant();
        return !evaluatedAt.isAfter(now.plusSeconds(5)) && !evaluatedAt.isBefore(now.minusSeconds(30));
    }

    private static boolean uuidV7(String value) {
        try {
            UUID id = UUID.fromString(value);
            return id.toString().equals(value) && id.version() == 7 && id.variant() == 2;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static boolean requiredText(String value, int maxLength) {
        return !value.isBlank() && boundedText(value, maxLength);
    }

    private static boolean boundedText(String value, int maxLength) {
        return value.length() <= maxLength && value.indexOf('\0') < 0;
    }

    private boolean future(com.google.protobuf.Timestamp timestamp) {
        return instant(timestamp).isAfter(clock.instant());
    }

    private static Instant instant(com.google.protobuf.Timestamp timestamp) {
        if (timestamp.getSeconds() < -62135596800L || timestamp.getSeconds() > 253402300799L
                || timestamp.getNanos() < 0 || timestamp.getNanos() > 999999999) {
            throw new DependencyProtocolException();
        }
        return Instant.ofEpochSecond(timestamp.getSeconds(), timestamp.getNanos());
    }

    private static long deadlineMillis(Duration budget) {
        if (budget == null || budget.isNegative() || budget.isZero() || budget.toMillis() < 1) {
            throw new IllegalArgumentException("Positive RPC budget required");
        }
        return Math.min(2000, budget.toMillis());
    }

    public static class DependencyProtocolException extends RuntimeException {
        public DependencyProtocolException() {
            super("Dependency returned an invalid authentication decision");
        }
    }
}
