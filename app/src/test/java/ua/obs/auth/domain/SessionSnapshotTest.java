package ua.obs.auth.domain;

import static org.assertj.core.api.Assertions.*;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import ua.obs.auth.api.v1.SessionDenialReason;

class SessionSnapshotTest {
    @Test
    void expiryBoundaryIsExclusive() {
        Instant expiry = Instant.parse("2026-10-03T12:00:00Z");
        var session = new SessionSnapshot("ACTIVE", "ACTIVE", 0, 0,
                expiry, expiry.plusSeconds(60), expiry.minusSeconds(60), null, "customer-login-mfa-v1");
        assertThat(session.evaluateAt(expiry.minusNanos(1))).isEqualTo(SessionDenialReason.SESSION_DENIAL_REASON_NONE);
        assertThat(session.evaluateAt(expiry)).isEqualTo(SessionDenialReason.SESSION_DENIAL_REASON_EXPIRED);
    }
}
