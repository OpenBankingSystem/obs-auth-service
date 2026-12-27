package ua.obs.auth.login;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("auth.login")
public record LoginProperties(boolean enabled, String issuer, String signingKeyId,
        Path signingPrivateKey, Path signingPublicCertificate, Map<String, Path> verificationCertificates,
        Instant legacyRsaVerifyUntil, String activeReferenceKey, Map<String, String> referenceKeys,
        Duration accessLifetime, Duration idleLifetime, Duration absoluteLifetime,
        Duration attemptLifetime, String mfaPolicy, Set<String> stepUpPolicies) {
    public LoginProperties {
        referenceKeys = referenceKeys == null ? Map.of() : Map.copyOf(referenceKeys);
        verificationCertificates = verificationCertificates == null ? Map.of() : Map.copyOf(verificationCertificates);
        stepUpPolicies = stepUpPolicies == null ? Set.of() : Set.copyOf(stepUpPolicies);
    }

    // Configuration includes secrets; never use the generated record toString.
    @Override
    public String toString() {
        return "LoginProperties[enabled=" + enabled + ", secrets=REDACTED]";
    }
}
