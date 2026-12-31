package ua.obs.auth.login;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import ua.obs.auth.network.ClientIpResolver;

@RestController
@RequestMapping("/api/auth")
@ConditionalOnProperty(name = "auth.login.enabled", havingValue = "true")
public class AuthenticationController {
    private static final String REFRESH_COOKIE = "__Secure-obs-refresh";
    private final AuthenticationWorkflow workflow;
    private final Clock clock;
    private final ActivationService activation;
    private final ClientIpResolver addresses;

    public AuthenticationController(AuthenticationWorkflow workflow, Clock clock, ActivationService activation,
            ClientIpResolver addresses) {
        this.workflow = workflow;
        this.clock = clock;
        this.activation = activation;
        this.addresses = addresses;
    }

    public record LoginRequest(@NotBlank @Size(max = 255) String identifier,
            @NotBlank @Size(max = 256) String password) {
        @Override public String toString() { return "LoginRequest[credentials=REDACTED]"; }
    }
    public record MfaRequest(@NotBlank @Size(max = 100) String attemptReference,
            @NotBlank @Size(max = 1024) String proof, @NotBlank @Size(max = 128) String requestId) {
        @Override public String toString() { return "MfaRequest[proof=REDACTED]"; }
    }
    public record ProfileRequest(@NotBlank @Size(max = 100) String profileReference) { }
    public record ActivationRequest(@NotBlank @Size(max = 43) String activationSecret,
            @NotBlank @Size(max = 256) String password) {
        @Override public String toString() { return "ActivationRequest[REDACTED]"; }
    }
    public record TokenResponse(String accessToken, String tokenType, long expiresIn) {
        @Override public String toString() { return "TokenResponse[accessToken=REDACTED]"; }
    }

    @GetMapping("/csrf")
    public ResponseEntity<Map<String, String>> csrf(CsrfToken token) {
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(Map.of("headerName", token.getHeaderName(), "token", token.getToken()));
    }

    @PostMapping("/login")
    public ResponseEntity<AuthenticationWorkflow.Challenge> login(@Valid @RequestBody LoginRequest request,
            HttpServletRequest servlet) {
        String agent = servlet.getHeader("User-Agent");
        if (agent == null) agent = "";
        if (agent.length() > 1024) agent = agent.substring(0, 1024);
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(workflow.beginLogin(request.identifier(), request.password(), addresses.resolve(servlet), agent));
    }

    @PostMapping("/activate")
    public ResponseEntity<Void> activate(@Valid @RequestBody ActivationRequest request, HttpServletRequest servlet) {
        activation.activate(request.activationSecret(), request.password(), addresses.resolve(servlet));
        return ResponseEntity.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store").build();
    }

    @PostMapping("/mfa/verify")
    public ResponseEntity<TokenResponse> verify(@Valid @RequestBody MfaRequest request, HttpServletRequest servlet) {
        return tokenResponse(workflow.verifyMfa(request.attemptReference(), request.proof(), request.requestId(), addresses.resolve(servlet)));
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(@CookieValue(name = REFRESH_COOKIE, required = false) String refresh,
            HttpServletRequest servlet) {
        return tokenResponse(workflow.refresh(refresh, addresses.resolve(servlet)));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @CookieValue(name = REFRESH_COOKIE, required = false) String refresh, HttpServletResponse response) {
        boolean clearCookie = true;
        try {
            String bearer = authorization != null && authorization.startsWith("Bearer ") && authorization.length() <= 8200
                    ? authorization.substring(7) : null;
            clearCookie = workflow.logout(bearer, refresh);
        } finally {
            // Signing out ends the session in this browser even when Auth could not record the revocation.
            if (clearCookie) response.addHeader(HttpHeaders.SET_COOKIE, refreshCookie("", Duration.ZERO).toString());
        }
        return ResponseEntity.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store").build();
    }

    @GetMapping("/profiles")
    public ResponseEntity<AuthenticationWorkflow.ProfilePage> profiles(
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestParam(defaultValue = "50") int pageSize, @RequestParam(defaultValue = "") String pageToken) {
        if (pageSize < 0 || pageSize > 100 || pageToken.length() > 2048) throw new IllegalArgumentException("Invalid pagination");
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(workflow.listProfiles(bearer(authorization), pageSize, pageToken));
    }

    @PostMapping("/profiles/select")
    public ResponseEntity<Map<String, String>> profile(@Valid @RequestBody ProfileRequest request, HttpServletRequest servlet,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authorization) {
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(Map.of("accessToken", workflow.selectProfile(bearer(authorization), request.profileReference(), addresses.resolve(servlet)), "tokenType", "Bearer"));
    }

    private ResponseEntity<TokenResponse> tokenResponse(AuthenticationWorkflow.IssuedSession session) {
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header(HttpHeaders.SET_COOKIE, refreshCookie(session.refreshSecret(),
                        Duration.between(clock.instant(), session.refreshExpiresAt())).toString())
                .body(new TokenResponse(session.accessToken(), "Bearer", session.expiresIn()));
    }

    private static ResponseCookie refreshCookie(String secret, Duration lifetime) {
        return ResponseCookie.from(REFRESH_COOKIE, secret).httpOnly(true).secure(true).sameSite("Strict")
                .path("/api/auth").maxAge(lifetime.isNegative() ? Duration.ZERO : lifetime).build();
    }

    private static String bearer(String header) {
        if (header == null || !header.startsWith("Bearer ") || header.length() > 8200) {
            throw new LoginRejected("INVALID_ACCESS_TOKEN");
        }
        return header.substring(7);
    }
}
