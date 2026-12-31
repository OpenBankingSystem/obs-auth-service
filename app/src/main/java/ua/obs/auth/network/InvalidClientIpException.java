package ua.obs.auth.network;

/** An address cannot be interpreted safely as a numeric client IP. */
public final class InvalidClientIpException extends IllegalArgumentException {
    public InvalidClientIpException(String message) {
        super(message);
    }
}
