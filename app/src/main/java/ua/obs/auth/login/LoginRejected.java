package ua.obs.auth.login;

public class LoginRejected extends RuntimeException {
    private final String reason;

    public LoginRejected(String reason) {
        super("Authentication request rejected");
        this.reason = reason;
    }

    public String reason() {
        return reason;
    }
}
