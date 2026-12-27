package ua.obs.auth.login;

import java.time.Duration;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@ConditionalOnProperty(name = "auth.login.enabled", havingValue = "true")
public class JwksController {
    private final AccessTokenIssuer tokens;
    private final CacheControl cache;

    public JwksController(AccessTokenIssuer tokens, LoginProperties properties) {
        this.tokens = tokens;
        // Never let a shared cache keep a legacy verification key past its deadline.
        cache = properties.legacyRsaVerifyUntil() == null
                ? CacheControl.maxAge(Duration.ofMinutes(1)).cachePublic().mustRevalidate()
                : CacheControl.noStore();
    }

    @GetMapping({"/.well-known/jwks.json", "/api/auth/jwks"})
    public ResponseEntity<Map<String, Object>> keys() {
        return ResponseEntity.ok().cacheControl(cache).body(tokens.publicKeys());
    }
}
