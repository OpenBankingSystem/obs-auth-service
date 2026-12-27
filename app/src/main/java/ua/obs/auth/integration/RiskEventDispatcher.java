package ua.obs.auth.integration;

import com.google.protobuf.InvalidProtocolBufferException;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.antifraud.api.v1.AuthenticationRiskServiceGrpc;
import ua.obs.antifraud.api.v1.RecordSecurityEventRequest;
import ua.obs.antifraud.api.v1.ReportAuthenticationOutcomeRequest;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;

/**
 * Delivers outbox events to anti-fraud at least once. Rows are claimed with SKIP LOCKED and a lease, so
 * replicas share the work and a crashed replica's claims return after the lease. Unavailability backs off
 * exponentially; a request anti-fraud rejects as invalid or unknown is parked as failed rather than retried forever.
 */
@Component
public class RiskEventDispatcher {
    private static final Logger log = LoggerFactory.getLogger(RiskEventDispatcher.class);
    private static final int BATCH = 50;
    private static final Duration LEASE = Duration.ofMinutes(1);
    private static final Duration MAX_BACKOFF = Duration.ofMinutes(10);
    private static final Duration DELIVERED_RETENTION = Duration.ofDays(7);
    private static final Set<Status.Code> PERMANENT = Set.of(Status.Code.INVALID_ARGUMENT, Status.Code.NOT_FOUND, Status.Code.ALREADY_EXISTS);
    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;
    private final AuthenticationRiskServiceGrpc.AuthenticationRiskServiceBlockingStub risk;
    private final SecurityEventServiceGrpc.SecurityEventServiceBlockingStub events;
    private final Clock clock;

    private record Claimed(UUID id, String kind, byte[] payload, int attempts) { }

    public RiskEventDispatcher(JdbcClient jdbc, PlatformTransactionManager manager,
            AuthenticationRiskServiceGrpc.AuthenticationRiskServiceBlockingStub risk,
            SecurityEventServiceGrpc.SecurityEventServiceBlockingStub events, Clock clock) {
        this.jdbc = jdbc;
        this.transactions = new TransactionTemplate(manager);
        this.risk = risk;
        this.events = events;
        this.clock = clock;
    }

    /** Delivers every due event once; returns how many were delivered. */
    public int dispatchDue() {
        int delivered = 0;
        for (var event : claim()) {
            try {
                send(event);
                mark(event.id(), "delivered_at = :now, last_error = NULL", null, clock.instant());
                delivered++;
            } catch (StatusRuntimeException ex) {
                var code = ex.getStatus().getCode();
                Instant now = clock.instant();
                if (PERMANENT.contains(code)) {
                    log.warn("Anti-fraud rejected risk event {} ({}): parked as failed", event.id(), code);
                    mark(event.id(), "failed_at = :now, last_error = :error", code.name(), now);
                } else {
                    long seconds = Math.min(MAX_BACKOFF.toSeconds(), 1L << Math.min(event.attempts(), 20));
                    jdbc.sql("UPDATE auth.risk_event_outbox SET next_attempt_at = :next, last_error = :error WHERE id = :id")
                            .param("next", Timestamp.from(now.plusSeconds(seconds))).param("error", code.name()).param("id", event.id()).update();
                }
            }
        }
        jdbc.sql("""
                DELETE FROM auth.risk_event_outbox WHERE id IN (
                    SELECT id FROM auth.risk_event_outbox WHERE delivered_at < :before LIMIT 500)
                """).param("before", Timestamp.from(clock.instant().minus(DELIVERED_RETENTION))).update();
        return delivered;
    }

    private List<Claimed> claim() {
        return transactions.execute(status -> {
            Instant now = clock.instant();
            var due = jdbc.sql("""
                    SELECT id, kind, payload, attempts FROM auth.risk_event_outbox
                     WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= :now
                     ORDER BY next_attempt_at LIMIT :batch FOR UPDATE SKIP LOCKED
                    """).param("now", Timestamp.from(now)).param("batch", BATCH)
                    .query((rs, row) -> new Claimed(rs.getObject("id", UUID.class), rs.getString("kind"), rs.getBytes("payload"),
                            rs.getInt("attempts") + 1)).list();
            for (var event : due) {
                jdbc.sql("UPDATE auth.risk_event_outbox SET attempts = :attempts, next_attempt_at = :lease WHERE id = :id")
                        .param("attempts", event.attempts()).param("lease", Timestamp.from(now.plus(LEASE))).param("id", event.id()).update();
            }
            return due;
        });
    }

    private void send(Claimed event) {
        try {
            switch (event.kind()) {
                case "AUTHENTICATION_OUTCOME" -> risk.withDeadlineAfter(2, TimeUnit.SECONDS)
                        .reportAuthenticationOutcome(ReportAuthenticationOutcomeRequest.parseFrom(event.payload()));
                case "SECURITY_EVENT" -> events.withDeadlineAfter(2, TimeUnit.SECONDS)
                        .recordSecurityEvent(RecordSecurityEventRequest.parseFrom(event.payload()));
                default -> throw new IllegalStateException("Unknown risk event kind");
            }
        } catch (InvalidProtocolBufferException ex) {
            throw Status.INVALID_ARGUMENT.withDescription("Unreadable outbox payload").asRuntimeException();
        }
    }

    private void mark(UUID id, String assignments, String error, Instant now) {
        var sql = jdbc.sql("UPDATE auth.risk_event_outbox SET " + assignments + " WHERE id = :id").param("id", id).param("now", Timestamp.from(now));
        if (error != null) sql = sql.param("error", error);
        sql.update();
    }
}
