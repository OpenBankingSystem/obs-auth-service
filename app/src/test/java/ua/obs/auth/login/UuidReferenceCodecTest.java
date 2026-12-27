package ua.obs.auth.login;

import static org.assertj.core.api.Assertions.*;
import java.time.Clock;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.Test;
import ua.obs.auth.domain.UuidV7Generator;

class UuidReferenceCodecTest {
    private static final String KEY_1 = Base64.getEncoder().encodeToString(new byte[32]);
    private static final String KEY_2 = differentKey();

    private static String differentKey() {
        byte[] bytes = new byte[32];
        java.util.Arrays.fill(bytes, (byte) 1);
        return Base64.getEncoder().encodeToString(bytes);
    }

    @Test
    void hidesTimestampAndIdentityWithRandomizedAuthenticatedEncryption() {
        var codec = new UuidReferenceCodec("v1", Map.of("v1", KEY_1));
        var id = new UuidV7Generator(Clock.systemUTC()).nextId();
        String first = codec.encode(id, "user");
        String second = codec.encode(id, "user");
        assertThat(first).isNotEqualTo(second).doesNotContain(id.toString());
        assertThat(codec.decode(first, "user")).isEqualTo(id);
        assertThat(codec.decode(second, "user")).isEqualTo(id);
        assertThatThrownBy(() -> codec.decode(first, "profile")).isInstanceOf(IllegalArgumentException.class);
        char replaced = first.charAt(10) == 'A' ? 'B' : 'A';
        String tampered = first.substring(0, 10) + replaced + first.substring(11);
        assertThatThrownBy(() -> codec.decode(tampered, "user")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void keyRotationReadsOldReferencesAndWritesWithActiveKey() {
        var old = new UuidReferenceCodec("v1", Map.of("v1", KEY_1));
        var rotated = new UuidReferenceCodec("v2", Map.of("v1", KEY_1, "v2", KEY_2));
        var id = new UuidV7Generator(Clock.systemUTC()).nextId();
        assertThat(rotated.decode(old.encode(id, "attempt"), "attempt")).isEqualTo(id);
        assertThat(rotated.encode(id, "attempt")).startsWith("v2.");
    }
}
