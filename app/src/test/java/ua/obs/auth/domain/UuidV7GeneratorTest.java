package ua.obs.auth.domain;

import static org.assertj.core.api.Assertions.*;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class UuidV7GeneratorTest {
    @Test
    void encodesRfcVersionVariantAndTimestampWithoutCollisionsWithinOneMillisecond() {
        var instant = Instant.parse("2026-10-03T12:00:00Z");
        var generator = new UuidV7Generator(Clock.fixed(instant, ZoneOffset.UTC));
        var generated = new HashSet<UUID>();
        for (int i = 0; i < 10000; i++) {
            UUID id = generator.nextId();
            assertThat(id.version()).isEqualTo(7);
            assertThat(id.variant()).isEqualTo(2);
            assertThat(id.getMostSignificantBits() >>> 16).isEqualTo(instant.toEpochMilli());
            assertThat(generated.add(id)).isTrue();
        }
    }
}
