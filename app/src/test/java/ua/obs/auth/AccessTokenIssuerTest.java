package ua.obs.auth;

import static org.assertj.core.api.Assertions.*;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import ua.obs.auth.domain.UuidV7Generator;
import ua.obs.auth.login.*;

class AccessTokenIssuerTest {
    static final TlsTestMaterial tls;
    static {
        try { tls = new TlsTestMaterial(); }
        catch (Exception ex) { throw new ExceptionInInitializerError(ex); }
    }

    @AfterAll
    static void cleanup() throws Exception {
        try (var paths = Files.walk(tls.directory)) {
            for (var path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
        }
    }

    @Test
    void tokenExpiresAndRejectsTamperingWrongAudienceAndBankIssuer() throws Exception {
        var clock = new MutableClock();
        var ids = new UuidV7Generator(clock);
        var properties = properties("client-v1", tls.authorized, Map.of());
        var codec = new UuidReferenceCodec(properties.activeReferenceKey(), properties.referenceKeys());
        var issuer = new AccessTokenIssuer(properties, clock, ids, codec);
        var context = new AccessTokenIssuer.TokenContext(ids.nextId(), ids.nextId(), null, null,
                AccessTokenIssuer.PROFILE_AUDIENCE, clock.instant(), List.of("pwd", "otp"), "customer-login-mfa-v1");
        String encoded = issuer.issue(context, clock.instant().plusSeconds(3600));
        assertThat(issuer.verify(encoded, AccessTokenIssuer.PROFILE_AUDIENCE).userId()).isEqualTo(context.userId());
        assertThat(SignedJWT.parse(encoded).getJWTClaimsSet().getSubject()).doesNotContain(context.userId().toString());
        assertThatThrownBy(() -> issuer.verify(encoded, AccessTokenIssuer.CORPORATE_AUDIENCE)).isInstanceOf(LoginRejected.class);
        String[] parts = encoded.split("\\.");
        String signature = parts[2];
        parts[2] = (signature.charAt(0) == 'A' ? "B" : "A") + signature.substring(1);
        assertThatThrownBy(() -> issuer.verify(String.join(".", parts), AccessTokenIssuer.PROFILE_AUDIENCE))
                .isInstanceOf(LoginRejected.class);
        var original = SignedJWT.parse(encoded);
        var bankClaims = new JWTClaimsSet.Builder(original.getJWTClaimsSet()).issuer("urn:obs:staff-auth").build();
        var bankToken = new SignedJWT(original.getHeader(), bankClaims);
        bankToken.sign(rsaSigner(tls.authorized));
        assertThatThrownBy(() -> issuer.verify(bankToken.serialize(), AccessTokenIssuer.PROFILE_AUDIENCE)).isInstanceOf(LoginRejected.class);
        clock.now = clock.now.plusSeconds(300);
        assertThatThrownBy(() -> issuer.verify(encoded, AccessTokenIssuer.PROFILE_AUDIENCE)).isInstanceOf(LoginRejected.class);
    }

    @Test
    void signingKeyRotationPreservesOldPublicKeyAndAcceptsOldTokens() {
        var clock = new MutableClock();
        var ids = new UuidV7Generator(clock);
        var firstProperties = properties("client-v1", tls.authorized, Map.of());
        var codec = new UuidReferenceCodec(firstProperties.activeReferenceKey(), firstProperties.referenceKeys());
        var oldIssuer = new AccessTokenIssuer(firstProperties, clock, ids, codec);
        var rotated = new AccessTokenIssuer(properties("client-v2", tls.denied,
                Map.of("client-v1", tls.authorized.certificate())), clock, ids, codec);
        var context = new AccessTokenIssuer.TokenContext(ids.nextId(), ids.nextId(), null, null,
                AccessTokenIssuer.PROFILE_AUDIENCE, clock.instant(), List.of("pwd", "otp"), "customer-login-mfa-v1");
        String oldToken = oldIssuer.issue(context, clock.instant().plusSeconds(3600));
        assertThat(rotated.verify(oldToken, AccessTokenIssuer.PROFILE_AUDIENCE).userId()).isEqualTo(context.userId());
        assertThat((List<?>) rotated.publicKeys().get("keys")).hasSize(2);
    }

    @Test
    void stagedRolloverAcrossAlgorithmsPublishesOnlyPublicKeysAndRetiresOldTokens() throws Exception {
        var ec = tls.signingLeaf("next", "EC", 384);
        var clock = new MutableClock();
        var staged = issuer(properties("rsa", tls.authorized, Map.of("ec", ec.certificate())), clock);
        var switched = issuer(properties("ec", ec, Map.of("rsa", tls.authorized.certificate())), clock);
        var retired = issuer(properties("ec", ec, Map.of()), clock);
        var original = issue(staged, clock);
        var fresh = issue(switched, clock);
        var parsed = SignedJWT.parse(fresh);
        assertThat(parsed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES384);
        assertThat(parsed.getHeader().getKeyID()).isEqualTo("ec");
        var publicKeys = JWKSet.parse(staged.publicKeys());
        assertThat(publicKeys.getKeys()).hasSize(2).allSatisfy(key -> {
            assertThat(key.isPrivate()).isFalse();
            assertThat(key.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
        });
        assertThat(publicKeys.getKeyByKeyId("rsa").getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(parsed.verify(new ECDSAVerifier(publicKeys.getKeyByKeyId("ec").toECKey()))).isTrue();
        assertThat(staged.verify(fresh, AccessTokenIssuer.PROFILE_AUDIENCE))
                .isEqualTo(retired.verify(fresh, AccessTokenIssuer.PROFILE_AUDIENCE));
        assertThat(switched.verify(original, AccessTokenIssuer.PROFILE_AUDIENCE))
                .isEqualTo(staged.verify(original, AccessTokenIssuer.PROFILE_AUDIENCE));
        assertThatThrownBy(() -> retired.verify(original, AccessTokenIssuer.PROFILE_AUDIENCE)).isInstanceOf(LoginRejected.class);
    }

    @Test
    void onlyThePinnedAlgorithmAndKidAreAcceptedEvenWithValidRsaSignatures() throws Exception {
        var clock = new MutableClock();
        var issuer = issuer(properties("rsa", tls.authorized, Map.of()), clock);
        var claims = SignedJWT.parse(issue(issuer, clock)).getJWTClaimsSet();
        for (var header : List.of(
                new JWSHeader.Builder(JWSAlgorithm.RS384).type(JOSEObjectType.JWT).keyID("rsa").build(),
                new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID("unknown").build(),
                new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build())) {
            var token = new SignedJWT(header, claims);
            token.sign(rsaSigner(tls.authorized));
            assertThatThrownBy(() -> issuer.verify(token.serialize(), AccessTokenIssuer.PROFILE_AUDIENCE))
                    .isInstanceOf(LoginRejected.class);
        }
    }

    @Test
    void legacyRsa2048IsOptInVerificationOnlyAndExpiresWithoutRestart() throws Exception {
        var legacy = tls.signingLeaf("legacy", "RSA", 2048);
        var clock = new MutableClock();
        var deadline = clock.instant().plusSeconds(90);
        var overlap = Map.of("old", legacy.certificate());
        assertThatThrownBy(() -> issuer(properties("old", legacy, Map.of(), deadline), clock))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> issuer(properties("rsa", tls.authorized, overlap), clock))
                .isInstanceOf(IllegalStateException.class);
        var issuer = issuer(properties("rsa", tls.authorized, overlap, deadline), clock);
        var claims = SignedJWT.parse(issue(issuer, clock)).getJWTClaimsSet();
        var old = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID("old").build(), claims);
        old.sign(rsaSigner(legacy));
        assertThat(issuer.verify(old.serialize(), AccessTokenIssuer.PROFILE_AUDIENCE)).isNotNull();
        assertThat(JWKSet.parse(issuer.publicKeys()).getKeyByKeyId("old")).isNotNull();
        clock.now = deadline;
        assertThat(JWKSet.parse(issuer.publicKeys()).getKeyByKeyId("old")).isNull();
        assertThatThrownBy(() -> issuer.verify(old.serialize(), AccessTokenIssuer.PROFILE_AUDIENCE))
                .isInstanceOf(LoginRejected.class);
    }

    @Test
    void rejectsWrongCurveMismatchedKeysAndConflictingKidsAtStartup() throws Exception {
        var clock = new MutableClock();
        var wrong = tls.signingLeaf("p256", "EC", 256);
        var ec = tls.signingLeaf("ec", "EC", 384);
        var other = tls.signingLeaf("other", "EC", 384);
        var mismatched = new TlsTestMaterial.Leaf(ec.certificate(), other.key());
        for (var config : List.of(properties("active", wrong, Map.of()), properties("active", mismatched, Map.of()),
                properties("active", ec, Map.of("active", tls.authorized.certificate())),
                properties("active", ec, Map.of("wrong", wrong.certificate())))) {
            assertThatThrownBy(() -> issuer(config, clock)).isInstanceOf(IllegalStateException.class);
        }
    }

    private static RSASSASigner rsaSigner(TlsTestMaterial.Leaf leaf) throws Exception {
        String pem = Files.readString(leaf.key());
        var key = (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(
                Base64.getMimeDecoder().decode(pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", ""))));
        return new RSASSASigner(key);
    }

    private static AccessTokenIssuer issuer(LoginProperties config, Clock clock) {
        return new AccessTokenIssuer(config, clock, new UuidV7Generator(clock),
                new UuidReferenceCodec(config.activeReferenceKey(), config.referenceKeys()));
    }

    private static String issue(AccessTokenIssuer issuer, Clock clock) {
        var ids = new UuidV7Generator(clock);
        var context = new AccessTokenIssuer.TokenContext(ids.nextId(), ids.nextId(), null, null,
                AccessTokenIssuer.PROFILE_AUDIENCE, clock.instant(), List.of("pwd", "otp"), "customer-login-mfa-v1");
        return issuer.issue(context, clock.instant().plusSeconds(3600));
    }

    private static LoginProperties properties(String keyId, TlsTestMaterial.Leaf leaf, Map<String, Path> oldKeys) {
        return properties(keyId, leaf, oldKeys, null);
    }

    private static LoginProperties properties(String keyId, TlsTestMaterial.Leaf leaf, Map<String, Path> oldKeys,
            Instant deadline) {
        return new LoginProperties(true, "urn:obs:client-auth", keyId, leaf.key(), leaf.certificate(), oldKeys, deadline,
                "v1", Map.of("v1", Base64.getEncoder().encodeToString(new byte[32])),
                Duration.ofMinutes(5), Duration.ofMinutes(15), Duration.ofHours(8), Duration.ofMinutes(5),
                "customer-login-mfa-v1", java.util.Set.of());
    }

    static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-10-03T12:00:00Z");
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}
