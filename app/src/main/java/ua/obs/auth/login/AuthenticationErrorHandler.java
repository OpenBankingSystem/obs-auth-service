package ua.obs.auth.login;

import io.grpc.StatusRuntimeException;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import ua.obs.auth.integration.AuthenticationDependencies;

@RestControllerAdvice(assignableTypes = AuthenticationController.class)
public class AuthenticationErrorHandler {
    public record ErrorResponse(String code) { }

    @ExceptionHandler(LoginRejected.class)
    ResponseEntity<ErrorResponse> rejected(LoginRejected error) {
        HttpStatus status = switch (error.reason()) {
            case "RATE_LIMITED" -> HttpStatus.TOO_MANY_REQUESTS;
            case "PROFILE_ACCESS_DENIED" -> HttpStatus.FORBIDDEN;
            default -> HttpStatus.UNAUTHORIZED;
        };
        // Deliberately generic. Does not reveal whether a login/user/challenge exists.
        return ResponseEntity.status(status).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(new ErrorResponse(status == HttpStatus.TOO_MANY_REQUESTS ? "RATE_LIMITED" : "AUTHENTICATION_REJECTED"));
    }

    @ExceptionHandler({StatusRuntimeException.class, DataAccessException.class,
            AuthenticationDependencies.DependencyProtocolException.class})
    ResponseEntity<ErrorResponse> unavailable(RuntimeException error) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(new ErrorResponse("AUTHENTICATION_UNAVAILABLE"));
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, IllegalArgumentException.class})
    ResponseEntity<ErrorResponse> malformed(Exception error) {
        return ResponseEntity.badRequest().header(HttpHeaders.CACHE_CONTROL, "no-store").body(new ErrorResponse("INVALID_REQUEST"));
    }
}
