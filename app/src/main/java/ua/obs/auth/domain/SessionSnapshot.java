package ua.obs.auth.domain;

import java.time.Instant;
import ua.obs.auth.api.v1.SessionDenialReason;

public record SessionSnapshot(String sessionStatus, String identityStatus,
        long sessionSecurityVersion, long identitySecurityVersion,
        Instant idleExpiresAt, Instant absoluteExpiresAt,
        Instant authenticatedAt, Instant mfaVerifiedAt, String assurancePolicy) {

    public SessionDenialReason evaluateAt(Instant now) {
        if (!"ACTIVE".equals(identityStatus)) {
            return SessionDenialReason.SESSION_DENIAL_REASON_IDENTITY_INACTIVE;
        }
        if (!"ACTIVE".equals(sessionStatus) || sessionSecurityVersion != identitySecurityVersion) {
            return SessionDenialReason.SESSION_DENIAL_REASON_REVOKED;
        }
        if (!now.isBefore(idleExpiresAt) || !now.isBefore(absoluteExpiresAt)) {
            return SessionDenialReason.SESSION_DENIAL_REASON_EXPIRED;
        }
        return SessionDenialReason.SESSION_DENIAL_REASON_NONE;
    }

    public Instant effectiveExpiry() {
        return idleExpiresAt.isBefore(absoluteExpiresAt) ? idleExpiresAt : absoluteExpiresAt;
    }
}
