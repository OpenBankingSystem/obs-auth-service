package ua.obs.auth.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import org.springframework.stereotype.Component;

@Component
public class OpaqueSecretDigests {
    private final SecureRandom random = new SecureRandom();

    public String createSecret() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public boolean isCanonical(String secret) {
        if (secret == null || secret.length() != 43) {
            return false;
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(secret);
            return decoded.length == 32 && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(secret);
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    public byte[] digest(String secret) {
        if (!isCanonical(secret)) {
            throw new IllegalArgumentException("Invalid refresh token format");
        }
        try {
            return MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
