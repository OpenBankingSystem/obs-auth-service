package ua.obs.auth.login;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import ua.obs.auth.domain.UuidV7Generator;

public final class AccessTokenIssuer {
    public static final String PROFILE_AUDIENCE = "obs-client-profiles";
    public static final String CORPORATE_AUDIENCE = "obs-corporate-api";
    private final LoginProperties properties;
    private final Clock clock;
    private final UuidV7Generator ids;
    private final UuidReferenceCodec references;
    private final JwtSigningKeys keys;

    public record TokenContext(UUID userId, UUID sessionId, UUID profileId, UUID legalEntityId,
            String audience, Instant authenticatedAt, List<String> methods, String assurancePolicy) { }

    public AccessTokenIssuer(LoginProperties properties, Clock clock, UuidV7Generator ids, UuidReferenceCodec references) {
        this.properties = properties;
        this.clock = clock;
        this.ids = ids;
        this.references = references;
        if (properties.issuer() == null || properties.issuer().isBlank()
                || properties.accessLifetime() == null || properties.accessLifetime().isNegative()
                || properties.accessLifetime().isZero()) {
            throw new IllegalArgumentException("Invalid token configuration");
        }
        keys = new JwtSigningKeys(properties);
    }

    public String issue(TokenContext context, Instant sessionExpiry) {
        try {
            Instant now = clock.instant();
            Instant expires = now.plus(properties.accessLifetime());
            if (sessionExpiry.isBefore(expires)) expires = sessionExpiry;
            if (!now.isBefore(expires)) throw new IllegalArgumentException("Session expired");
            var claims = new JWTClaimsSet.Builder().issuer(properties.issuer()).audience(context.audience())
                    .subject(references.encode(context.userId(), "user"))
                    .claim("sid", references.encode(context.sessionId(), "session"))
                    .issueTime(Date.from(now)).expirationTime(Date.from(expires))
                    .jwtID(references.encode(ids.nextId(), "token")).claim("auth_time", context.authenticatedAt().getEpochSecond())
                    .claim("amr", context.methods()).claim("acr", context.assurancePolicy());
            if (context.profileId() != null && context.legalEntityId() != null) {
                claims.claim("profile", references.encode(context.profileId(), "profile"))
                        .claim("entity", references.encode(context.legalEntityId(), "entity"));
            }
            return keys.sign(claims.build());
        } catch (Exception ex) {
            throw new IllegalStateException("Access token issuance failed", ex);
        }
    }

    public TokenContext verify(String serialized, String audience) {
        try {
            if (serialized == null || serialized.length() > 8192) {
                throw new IllegalArgumentException();
            }
            var token = SignedJWT.parse(serialized);
            Instant now = clock.instant();
            if (!keys.verify(token, now)) throw new IllegalArgumentException();
            var claims = token.getJWTClaimsSet();
            if (!properties.issuer().equals(claims.getIssuer()) || !List.of(audience).equals(claims.getAudience())
                    || claims.getExpirationTime() == null || !now.isBefore(claims.getExpirationTime().toInstant())
                    || claims.getIssueTime() == null || claims.getIssueTime().toInstant().isAfter(now.plusSeconds(5))
                    || (claims.getNotBeforeTime() != null && now.isBefore(claims.getNotBeforeTime().toInstant()))) {
                throw new IllegalArgumentException();
            }
            String profile = claims.getStringClaim("profile");
            String entity = claims.getStringClaim("entity");
            if ((profile == null) != (entity == null)
                    || (CORPORATE_AUDIENCE.equals(audience) && profile == null)
                    || (PROFILE_AUDIENCE.equals(audience) && profile != null)
                    || claims.getStringClaim("acr") == null || claims.getStringClaim("acr").isBlank()
                    || claims.getStringListClaim("amr") == null || !claims.getStringListClaim("amr").containsAll(List.of("pwd", "otp"))
                    || claims.getLongClaim("auth_time") == null || claims.getLongClaim("auth_time") < 0
                    || claims.getLongClaim("auth_time") > now.plusSeconds(5).getEpochSecond()) {
                throw new IllegalArgumentException();
            }
            return new TokenContext(references.decode(claims.getSubject(), "user"),
                    references.decode(claims.getStringClaim("sid"), "session"),
                    profile == null ? null : references.decode(profile, "profile"),
                    entity == null ? null : references.decode(entity, "entity"), audience,
                    Instant.ofEpochSecond(claims.getLongClaim("auth_time")), claims.getStringListClaim("amr"),
                    claims.getStringClaim("acr"));
        } catch (Exception ex) {
            throw new LoginRejected("INVALID_ACCESS_TOKEN");
        }
    }

    JWKSet verificationKeys() {
        return keys.publicKeys(clock.instant());
    }

    public Map<String, Object> publicKeys() {
        return verificationKeys().toJSONObject();
    }
}
