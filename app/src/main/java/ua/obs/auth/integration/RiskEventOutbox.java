package ua.obs.auth.integration;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.springframework.data.annotation.Id;
import org.springframework.data.jdbc.core.JdbcAggregateOperations;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.api.v1.AuthenticationOutcome;
import ua.obs.antifraud.api.v1.RecordSecurityEventRequest;
import ua.obs.antifraud.api.v1.ReportAuthenticationOutcomeRequest;
import ua.obs.antifraud.api.v1.SecurityEventType;
import ua.obs.auth.domain.UuidV7Generator;

/**
 * Records what anti-fraud must learn: second-factor outcomes and security changes. Call inside the
 * transaction that makes the change, so an event exists exactly when its change was committed.
 */
@Component
public class RiskEventOutbox {
    private final JdbcAggregateOperations rows;
    private final UuidV7Generator ids;
    private final Clock clock;

    public RiskEventOutbox(JdbcAggregateOperations rows, UuidV7Generator ids, Clock clock) {
        this.rows = rows;
        this.ids = ids;
        this.clock = clock;
    }

    public void authenticationOutcome(UUID decisionId, UUID userId, UUID attemptId, AuthenticationOutcome outcome) {
        UUID id = ids.nextId();
        Instant now = now();
        enqueue(id, "AUTHENTICATION_OUTCOME", ReportAuthenticationOutcomeRequest.newBuilder().setIdempotencyKey(id.toString())
                .setDecisionId(decisionId.toString()).setUserId(userId.toString()).setAuthenticationAttemptId(attemptId.toString())
                .setOutcome(outcome).setOccurredAt(timestamp(now)).build().toByteArray(), now);
    }

    public void securityEvent(UUID userId, SecurityEventType type) {
        UUID id = ids.nextId();
        Instant now = now();
        enqueue(id, "SECURITY_EVENT", RecordSecurityEventRequest.newBuilder().setEventId(id.toString()).setUserId(userId.toString())
                .setType(type).setOccurredAt(timestamp(now)).build().toByteArray(), now);
    }

    private void enqueue(UUID id, String kind, byte[] payload, Instant now) {
        rows.insert(new Row(id, kind, payload, now, now));
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    private static com.google.protobuf.Timestamp timestamp(Instant instant) {
        return com.google.protobuf.Timestamp.newBuilder().setSeconds(instant.getEpochSecond()).setNanos(instant.getNano()).build();
    }

    /** Columns set on enqueue; delivery bookkeeping keeps its defaults until {@link RiskEventDispatcher} claims the row. */
    @Table(schema = "auth", value = "risk_event_outbox")
    record Row(@Id UUID id, String kind, byte[] payload, Instant createdAt, Instant nextAttemptAt) { }
}
