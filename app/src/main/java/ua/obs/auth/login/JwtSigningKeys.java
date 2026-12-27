package ua.obs.auth.login;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;

/** One signing pair and an overlapping set of pinned public verification keys. */
final class JwtSigningKeys {
    private record VerificationKey(JWK jwk, JWSVerifier verifier, Instant verifyUntil) {
        boolean available(Instant now) {
            return verifyUntil == null || now.isBefore(verifyUntil);
        }
    }

    private final JWSSigner signer;
    private final JWSHeader header;
    private final Map<String, VerificationKey> keys = new TreeMap<>();

    JwtSigningKeys(LoginProperties properties) {
        try {
            String kid = properties.signingKeyId();
            var active = load(kid, properties.signingPublicCertificate(), null);
            keys.put(kid, active);
            for (var entry : properties.verificationCertificates().entrySet()) {
                if (kid.equals(entry.getKey())) throw new IllegalArgumentException("Duplicate JWT kid");
                keys.put(entry.getKey(), load(entry.getKey(), entry.getValue(), properties.legacyRsaVerifyUntil()));
            }

            var algorithm = (JWSAlgorithm) active.jwk().getAlgorithm();
            header = new JWSHeader.Builder(algorithm).keyID(kid).type(JOSEObjectType.JWT).build();
            var spec = privateKey(properties.signingPrivateKey());
            signer = JWSAlgorithm.ES384.equals(algorithm)
                    ? new ECDSASigner((ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(spec))
                    : new RSASSASigner(KeyFactory.getInstance("RSA").generatePrivate(spec));

            // Check the actual pair at startup for both key types, before issuing any token.
            byte[] probe = "OBS JWT key pair check".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            if (!active.verifier().verify(header, probe, signer.sign(header, probe))) {
                throw new IllegalArgumentException("JWT signing key and certificate do not match");
            }
        } catch (Exception ex) {
            throw new IllegalStateException("Cannot initialize JWT signing material", ex);
        }
    }

    private static PKCS8EncodedKeySpec privateKey(Path path) throws IOException {
        String pem = Files.readString(path).strip();
        String begin = "-----BEGIN PRIVATE KEY-----";
        String end = "-----END PRIVATE KEY-----";
        if (!pem.startsWith(begin) || !pem.endsWith(end)) {
            throw new IllegalArgumentException("JWT signing key must be PKCS8 PEM");
        }
        String encoded = pem.substring(begin.length(), pem.length() - end.length()).replaceAll("\\s", "");
        return new PKCS8EncodedKeySpec(Base64.getDecoder().decode(encoded));
    }

    private static VerificationKey load(String kid, Path path, Instant legacyUntil)
            throws GeneralSecurityException, IOException, JOSEException {
        if (kid == null || !kid.matches("[A-Za-z0-9._-]{1,128}")) throw new IllegalArgumentException("Invalid JWT kid");
        X509Certificate certificate;
        try (var input = Files.newInputStream(path)) {
            certificate = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
        if (certificate.getKeyUsage() != null && !certificate.getKeyUsage()[0]) {
            throw new IllegalArgumentException("JWT certificate must allow digital signatures");
        }
        var key = certificate.getPublicKey();
        if (key instanceof ECPublicKey ec && Curve.P_384.equals(Curve.forECParameterSpec(ec.getParams()))) {
            var jwk = new ECKey.Builder(Curve.P_384, ec).keyID(kid).keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.ES384).build();
            return new VerificationKey(jwk, new ECDSAVerifier(ec), null);
        }
        if (key instanceof RSAPublicKey rsa) {
            int bits = rsa.getModulus().bitLength();
            if (bits >= 3072 || (bits == 2048 && legacyUntil != null)) {
                var jwk = new RSAKey.Builder(rsa).keyID(kid).keyUse(KeyUse.SIGNATURE)
                        .algorithm(JWSAlgorithm.RS256).build();
                return new VerificationKey(jwk, new RSASSAVerifier(rsa), bits == 2048 ? legacyUntil : null);
            }
        }
        throw new IllegalArgumentException("JWT requires EC P-384 or RSA 3072+");
    }

    String sign(JWTClaimsSet claims) throws JOSEException {
        var token = new SignedJWT(header, claims);
        token.sign(signer);
        return token.serialize();
    }

    boolean verify(SignedJWT token, Instant now) throws JOSEException {
        var incoming = token.getHeader();
        if (incoming.getKeyID() == null || !JOSEObjectType.JWT.equals(incoming.getType())) return false;
        var key = keys.get(incoming.getKeyID());
        return key != null && key.available(now)
                && key.jwk().getAlgorithm().equals(incoming.getAlgorithm()) && token.verify(key.verifier());
    }

    JWKSet publicKeys(Instant now) {
        return new JWKSet(keys.values().stream().filter(key -> key.available(now)).map(VerificationKey::jwk).toList());
    }
}
