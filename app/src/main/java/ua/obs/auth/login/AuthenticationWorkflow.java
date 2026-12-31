package ua.obs.auth.login;

import com.google.protobuf.Timestamp;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import ua.obs.auth.api.v1.SessionDenialReason;
import ua.obs.auth.domain.SessionSnapshot;
import ua.obs.auth.domain.UuidV7Generator;
import ua.obs.auth.integration.AuthenticationDependencies;
import ua.obs.auth.integration.RiskEventOutbox;
import ua.obs.auth.persistence.IdentityStore;
import ua.obs.auth.persistence.SessionStore;
import ua.obs.antifraud.api.v1.*;
import ua.obs.mfa.api.v1.*;
import ua.obs.access.api.v1.*;

@Service
@ConditionalOnProperty(name = "auth.login.enabled", havingValue = "true")
public class AuthenticationWorkflow {
    private final LoginStore login;
    private final IdentityStore identities;
    private final SessionStore sessions;
    private final AuthenticationDependencies dependencies;
    private final LoginProperties properties;
    private final AccessTokenIssuer tokens;
    private final UuidReferenceCodec references;
    private final UuidV7Generator ids;
    private final RiskEventOutbox riskEvents;
    private final Clock clock;
    private final BCryptPasswordEncoder passwords = new BCryptPasswordEncoder(12);
    private final String dummyHash = passwords.encode("not-an-account-password");

    public record Challenge(String attemptReference, String factor, Instant expiresAt, String maskedDestination) { }
    public record IssuedSession(String accessToken, String refreshSecret, long expiresIn, Instant refreshExpiresAt) {
        @Override public String toString() { return "IssuedSession[tokens=REDACTED]"; }
    }

    public record Profile(String profileReference, String legalEntityReference, String legalEntityName, String position) { }
    public record ProfilePage(List<Profile> profiles, String nextPageToken) { }

    public AuthenticationWorkflow(LoginStore login, IdentityStore identities, SessionStore sessions,
            AuthenticationDependencies dependencies, LoginProperties properties, AccessTokenIssuer tokens,
            UuidReferenceCodec references, UuidV7Generator ids, RiskEventOutbox riskEvents, Clock clock) {
        this.login = login;
        this.identities = identities;
        this.sessions = sessions;
        this.dependencies = dependencies;
        this.properties = properties;
        this.tokens = tokens;
        this.references = references;
        this.ids = ids;
        this.riskEvents = riskEvents;
        this.clock = clock;
        if (properties.mfaPolicy() == null || properties.mfaPolicy().isBlank()
                || properties.attemptLifetime() == null || properties.attemptLifetime().isNegative()
                || properties.attemptLifetime().isZero()) {
            throw new IllegalArgumentException("MFA policy and positive attempt TTL required");
        }
    }

    public Challenge beginLogin(String identifier, String password, String clientIp, String userAgent) {
        String normalized = identifier.strip().toLowerCase(Locale.ROOT);
        if (!login.addressAllowed("login-ip", clientIp, 20)
                || !login.rateAllowed("login-identifier", normalized, 10)) {
            throw new LoginRejected("RATE_LIMITED");
        }
        var credential = login.credential(normalized);
        boolean validLength = password.getBytes(StandardCharsets.UTF_8).length <= 72;
        boolean matches = passwords.matches(validLength ? password : "invalid-long-password",
                credential.map(LoginStore.Credential::hash).orElse(dummyHash));
        if (!validLength || !matches || credential.isEmpty()
                || !"ACTIVE".equals(credential.get().identityStatus()) || credential.get().mustChange()) {
            throw new LoginRejected("INVALID_CREDENTIALS");
        }
        var attempt = login.createAttempt(credential.get().userId(), clock.instant().plus(properties.attemptLifetime()));
        try {
            var risk = dependencies.assessRisk(AssessAuthenticationRiskRequest.newBuilder()
                    .setIdempotencyKey(ids.nextId().toString()).setUserId(attempt.userId().toString())
                    .setAuthenticationAttemptId(attempt.id().toString()).setAttemptedAt(timestamp(clock.instant()))
                    .setClientIp(clientIp).setUserAgent(userAgent).setClientApplicationId("obs-browser").build(), Duration.ofSeconds(2));
            if (risk.getDecision() == AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_DENY) {
                throw new LoginRejected("INVALID_CREDENTIALS");
            }
            String policy = properties.mfaPolicy();
            if (risk.getDecision() == AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_STEP_UP) {
                if (!properties.stepUpPolicies().contains(risk.getRequiredAssurancePolicy())) {
                    throw new LoginRejected("UNSUPPORTED_ASSURANCE_POLICY");
                }
                policy = risk.getRequiredAssurancePolicy();
            }
            Instant expiry = attempt.expiresAt();
            Instant riskExpiry = instant(risk.getValidUntil());
            if (riskExpiry.isBefore(expiry)) expiry = riskExpiry;
            var challenge = dependencies.beginChallenge(BeginAuthenticationChallengeRequest.newBuilder()
                    .setIdempotencyKey(ids.nextId().toString()).setUserId(attempt.userId().toString())
                    .setAuthenticationAttemptId(attempt.id().toString()).setRequiredAssurancePolicy(policy)
                    .setAttemptExpiresAt(timestamp(expiry)).build(), Duration.ofSeconds(2));
            login.attachChallenge(attempt.id(), internalId(challenge.getChallengeId()), policy,
                    internalId(risk.getDecisionId()), instant(challenge.getExpiresAt()));
            return new Challenge(references.encode(attempt.id(), "attempt"), challenge.getFactor().name(),
                    instant(challenge.getExpiresAt()), challenge.getMaskedDestination());
        } catch (RuntimeException ex) {
            login.rejectAttempt(attempt.id());
            throw ex;
        }
    }

    public IssuedSession verifyMfa(String attemptReference, String proof, String requestId, String clientIp) {
        UUID attemptId = externalId(attemptReference, "attempt");
        if (!login.addressAllowed("mfa-ip", clientIp, 30) || !login.rateAllowed("mfa-attempt", attemptId.toString(), 10)) {
            throw new LoginRejected("RATE_LIMITED");
        }
        var attempt = login.pendingAttempt(attemptId);
        var verification = dependencies.verifyChallenge(VerifyAuthenticationChallengeRequest.newBuilder()
                .setIdempotencyKey(requestId).setUserId(attempt.userId().toString())
                .setAuthenticationAttemptId(attempt.id().toString()).setChallengeId(attempt.challengeId().toString())
                .setProof(proof).build(), attempt.policy(), Duration.ofSeconds(2));
        if (verification.getOutcome() != AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED) {
            if (verification.getOutcome() != AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF) {
                login.rejectAttempt(attempt.id());
            }
            // A correct password followed by a failing second factor is what anti-fraud needs to hear about.
            switch (verification.getOutcome()) {
                case AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF -> reportOutcome(attempt, AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_REJECTED);
                case AUTHENTICATION_VERIFICATION_OUTCOME_ATTEMPTS_EXHAUSTED ->
                        reportOutcome(attempt, AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_EXHAUSTED);
                default -> { }
            }
            throw new LoginRejected("MFA_REJECTED");
        }
        var grant = login.completeAttempt(attempt.id(), instant(verification.getVerifiedAt()), properties, clientIp);
        reportOutcome(attempt, AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_VERIFIED);
        return issued(grant, null, null, AccessTokenIssuer.PROFILE_AUDIENCE);
    }

    public IssuedSession refresh(String secret, String clientIp) {
        if (!login.addressAllowed("refresh-ip", clientIp, 60)) throw new LoginRejected("RATE_LIMITED");
        var result = sessions.rotateRefreshSecret(secret, properties.idleLifetime());
        if (result.outcome() != SessionStore.RotationOutcome.ROTATED) throw new LoginRejected("INVALID_REFRESH_TOKEN");
        // Refresh always returns base context. Corporate access must be checked again.
        return issued(result.grant(), null, null, AccessTokenIssuer.PROFILE_AUDIENCE);
    }

    /**
     * Ends the session named by a valid bearer or, once that bearer has expired, by the refresh
     * cookie: otherwise the cookie would keep a signed-out session restorable in this browser.
     * Returns false only when the cookie belongs to another active session, such as a newer
     * sign-in in the same browser, which the caller must leave in place.
     */
    public boolean logout(String bearer, String refreshSecret) {
        var cookieSession = sessions.activeSessionOf(refreshSecret);
        var context = bearerContext(bearer);
        if (context == null) {
            cookieSession.ifPresent(owner -> sessions.revokeSession(owner.userId(), owner.sessionId()));
            return true;
        }
        sessions.revokeSession(context.userId(), context.sessionId());
        return cookieSession.map(owner -> owner.sessionId().equals(context.sessionId())).orElse(true);
    }

    private AccessTokenIssuer.TokenContext bearerContext(String bearer) {
        if (bearer == null) return null;
        try { return tokens.verify(bearer, AccessTokenIssuer.PROFILE_AUDIENCE); }
        catch (LoginRejected profile) {
            try { return tokens.verify(bearer, AccessTokenIssuer.CORPORATE_AUDIENCE); }
            catch (LoginRejected corporate) { return null; }
        }
    }

    public AccessTokenIssuer.TokenContext currentContext(String bearer, String audience) {
        var context = tokens.verify(bearer, audience);
        activeSession(context.userId(), context.sessionId());
        return context;
    }

    public String selectProfile(String bearer, String profileReference, String clientIp) {
        var context = currentContext(bearer, AccessTokenIssuer.PROFILE_AUDIENCE);
        UUID profileId = externalId(profileReference, "profile");
        var access = dependencies.resolveProfile(ResolveProfileAccessRequest.newBuilder().setUserId(context.userId().toString())
                .setProfileId(profileId.toString()).build(), Duration.ofSeconds(2));
        if (!access.getAllowed()) throw new LoginRejected("PROFILE_ACCESS_DENIED");
        var session = activeSession(context.userId(), context.sessionId());
        String selectedToken = tokens.issue(new AccessTokenIssuer.TokenContext(context.userId(), context.sessionId(), profileId,
                internalId(access.getLegalEntityId()), AccessTokenIssuer.CORPORATE_AUDIENCE,
                session.authenticatedAt(), List.of("pwd", "otp"), session.assurancePolicy()), session.effectiveExpiry());
        sessions.recordProfileSelection(context.userId(), context.sessionId(), profileId, internalId(access.getLegalEntityId()), clientIp);
        return selectedToken;
    }

    public ProfilePage listProfiles(String bearer, int pageSize, String pageToken) {
        var context = currentContext(bearer, AccessTokenIssuer.PROFILE_AUDIENCE);
        var response = dependencies.listProfiles(ListAccessibleProfilesRequest.newBuilder()
                .setUserId(context.userId().toString()).setPageSize(pageSize).setPageToken(pageToken).build(), Duration.ofSeconds(2));
        return new ProfilePage(response.getProfilesList().stream().map(profile -> new Profile(
                references.encode(internalId(profile.getProfileId()), "profile"),
                references.encode(internalId(profile.getLegalEntityId()), "entity"),
                profile.getLegalEntityDisplayName(), profile.getPositionDisplayName())).toList(), response.getNextPageToken());
    }

    private void reportOutcome(LoginStore.Attempt attempt, AuthenticationOutcome outcome) {
        if (attempt.riskDecisionId() != null) riskEvents.authenticationOutcome(attempt.riskDecisionId(), attempt.userId(), attempt.id(), outcome);
    }

    private IssuedSession issued(SessionStore.SessionGrant grant, UUID profileId, UUID entityId, String audience) {
        var session = activeSession(grant.userId(), grant.sessionId());
        String access = tokens.issue(new AccessTokenIssuer.TokenContext(grant.userId(), grant.sessionId(), profileId,
                entityId, audience, session.authenticatedAt(), List.of("pwd", "otp"), session.assurancePolicy()), session.effectiveExpiry());
        long lifetime = Math.min(properties.accessLifetime().toSeconds(),
                Duration.between(clock.instant(), session.effectiveExpiry()).toSeconds());
        return new IssuedSession(access, grant.refreshToken(), Math.max(0, lifetime), grant.expiresAt());
    }

    private SessionSnapshot activeSession(UUID userId, UUID sessionId) {
        var session = identities.findSession(userId, sessionId).orElseThrow(() -> new LoginRejected("INVALID_SESSION"));
        if (session.evaluateAt(clock.instant()) != SessionDenialReason.SESSION_DENIAL_REASON_NONE) {
            throw new LoginRejected("INVALID_SESSION");
        }
        return session;
    }

    private UUID externalId(String reference, String purpose) {
        try { return references.decode(reference, purpose); }
        catch (IllegalArgumentException ex) { throw new LoginRejected("INVALID_REFERENCE"); }
    }

    private static UUID internalId(String value) {
        try {
            UUID id = UUID.fromString(value);
            if (!id.toString().equals(value) || id.version() != 7 || id.variant() != 2) throw new IllegalArgumentException();
            return id;
        } catch (IllegalArgumentException ex) {
            throw new AuthenticationDependencies.DependencyProtocolException();
        }
    }

    private static Timestamp timestamp(Instant instant) {
        return Timestamp.newBuilder().setSeconds(instant.getEpochSecond()).setNanos(instant.getNano()).build();
    }

    private static Instant instant(Timestamp timestamp) {
        return Instant.ofEpochSecond(timestamp.getSeconds(), timestamp.getNanos());
    }
}
