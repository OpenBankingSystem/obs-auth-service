package ua.obs.auth.login;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// Uses standard authenticated encryption, never a custom cryptographic algorithm.
// Purpose is AAD: a profile reference cannot be substituted for a user/attempt.
public final class UuidReferenceCodec {
    private final String activeKey;
    private final Map<String, SecretKeySpec> keys;
    private final SecureRandom random = new SecureRandom();

    public UuidReferenceCodec(String activeKey, Map<String, String> encodedKeys) {
        this.activeKey = activeKey;
        Map<String, SecretKeySpec> decoded = new HashMap<>();
        for (var entry : encodedKeys.entrySet()) {
            if (!entry.getKey().matches("[a-zA-Z0-9_-]{1,32}")) {
                throw new IllegalArgumentException("Invalid reference key ID");
            }
            byte[] bytes = Base64.getDecoder().decode(entry.getValue());
            if (bytes.length != 32) {
                throw new IllegalArgumentException("UUID references require a 256-bit AES key");
            }
            decoded.put(entry.getKey(), new SecretKeySpec(bytes, "AES"));
        }
        this.keys = Map.copyOf(decoded);
        if (!keys.containsKey(activeKey)) {
            throw new IllegalArgumentException("Active reference key is missing");
        }
    }

    public String encode(UUID id, String purpose) {
        byte[] plain = ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
        return protect(plain, purpose);
    }

    public String sealActivationSecret(String secret) {
        return protect(secret.getBytes(StandardCharsets.US_ASCII), "activation-secret");
    }

    public String openActivationSecret(String ciphertext) {
        return new String(unprotect(ciphertext, "activation-secret"), StandardCharsets.US_ASCII);
    }

    private String protect(byte[] plain, String purpose) {
        try {
            byte[] nonce = new byte[12];
            random.nextBytes(nonce);
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keys.get(activeKey), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(aad(activeKey, purpose));
            byte[] encrypted = cipher.doFinal(plain);
            return activeKey + "." + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(ByteBuffer.allocate(12 + encrypted.length).put(nonce).put(encrypted).array());
        } catch (Exception ex) {
            throw new IllegalStateException("Reference encoding failed", ex);
        }
    }

    public UUID decode(String reference, String purpose) {
        try {
            byte[] bytes = unprotect(reference, purpose);
            if (bytes.length != 16) throw new IllegalArgumentException();
            var plain = ByteBuffer.wrap(bytes);
            UUID id = new UUID(plain.getLong(), plain.getLong());
            if (id.version() != 7 || id.variant() != 2) throw new IllegalArgumentException();
            return id;
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid opaque reference");
        }
    }

    private byte[] unprotect(String reference, String purpose) {
        try {
            if (reference == null || reference.length() > 512) {
                throw new IllegalArgumentException();
            }
            String[] parts = reference.split("\\.", -1);
            if (parts.length != 2 || !keys.containsKey(parts[0])) {
                throw new IllegalArgumentException();
            }
            byte[] bytes = Base64.getUrlDecoder().decode(parts[1]);
            if (bytes.length < 28 || !Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(parts[1])) {
                throw new IllegalArgumentException();
            }
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, keys.get(parts[0]), new GCMParameterSpec(128, bytes, 0, 12));
            cipher.updateAAD(aad(parts[0], purpose));
            return cipher.doFinal(bytes, 12, bytes.length - 12);
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid opaque reference");
        }
    }

    private static byte[] aad(String keyId, String purpose) {
        return ("obs-reference-v1:" + keyId + ":" + purpose).getBytes(StandardCharsets.UTF_8);
    }
}
