package ua.obs.auth.grpc;

import io.grpc.Status;
import java.util.UUID;

public final class RequestValidation {
    private RequestValidation() { }

    public static String requiredText(String value, int maxLength) {
        if (value == null || value.isBlank() || value.length() > maxLength || value.indexOf('\0') >= 0) {
            throw GrpcErrors.failure(Status.INVALID_ARGUMENT, "INVALID_FIELD", "Invalid required field");
        }
        return value;
    }

    public static UUID identifier(String value) {
        requiredText(value, 36);
        try {
            UUID id = UUID.fromString(value);
            if (!id.toString().equals(value) || id.variant() != 2 || id.version() != 7) {
                throw new IllegalArgumentException();
            }
            return id;
        } catch (IllegalArgumentException ex) {
            throw GrpcErrors.failure(Status.INVALID_ARGUMENT, "INVALID_IDENTIFIER", "Expected a canonical UUID v7");
        }
    }
}
