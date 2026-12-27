package ua.obs.auth.audit;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/** Failure boundary outside transaction advice; successes are inserted at explicit mutation hooks. */
@Aspect
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 40)
public class MutationAuditAspect {
    private final AuditTrail trail;
    public MutationAuditAspect(AuditTrail trail) { this.trail = trail; }
    @Around("execution(* ua.obs.auth.persistence.IdentityStore.provision(..)) || execution(* ua.obs.auth.persistence.IdentityAdministrationStore.setStatus(..)) || execution(* ua.obs.auth.login.ActivationService.issue(..)) || execution(* ua.obs.auth.login.ActivationService.issueForOnboarding(..)) || execution(* ua.obs.auth.login.ActivationService.activate(..)) || execution(* ua.obs.auth.login.AuthenticationWorkflow.beginLogin(..)) || execution(* ua.obs.auth.login.AuthenticationWorkflow.verifyMfa(..)) || execution(* ua.obs.auth.login.AuthenticationWorkflow.logout(..)) || execution(* ua.obs.auth.login.AuthenticationWorkflow.refresh(..)) || execution(* ua.obs.auth.login.AuthenticationWorkflow.selectProfile(..))")
    public Object attempt(ProceedingJoinPoint join) throws Throwable {
        Object[] args = join.getArgs();
        String method = join.getSignature().getName();
        Spec spec = specification(method, args);
        try { return join.proceed(); }
        catch (RuntimeException error) {
            if (method.equals("refresh") && reason(error).equals("INVALID_REFRESH_TOKEN")) throw error;
            if (!(error instanceof org.springframework.transaction.TransactionSystemException)
                    && !(error instanceof org.springframework.transaction.HeuristicCompletionException)) record(spec, error);
            else AuditAttemptMarker.uncertainCompletion();
            throw error;
        }
    }
    private Spec specification(String method, Object[] args) {
        AuditContext context = switch (method) {
            case "provision", "setStatus", "issue", "issueForOnboarding" -> caller(args[0]);
            default -> AuditContext.anonymous("WEB");
        };
        String action = switch (method) {
            case "provision" -> "IDENTITY_PROVISIONED";
            case "setStatus" -> "IDENTITY_STATUS_CHANGED";
            case "issue", "issueForOnboarding" -> "ACTIVATION_ISSUED";
            case "activate" -> "IDENTITY_ACTIVATED";
            case "logout" -> "USER_LOGOUT";
            case "refresh" -> "REFRESH_TOKEN_ROTATED";
            case "selectProfile" -> "PROFILE_ACCESS_ISSUED";
            default -> "USER_LOGIN";
        };
        String operation = switch (method) {
            case "provision", "issue", "issueForOnboarding" -> "CREATE";
            case "beginLogin", "verifyMfa" -> "LOGIN";
            case "logout" -> "LOGOUT";
            default -> "UPDATE";
        };
        return new Spec(context, action, operation, null, null);
    }
    private void record(Spec spec, RuntimeException error) {
        String reason = reason(error);
        AuditAttemptMarker.mark();
        try { trail.failure(spec.context(), spec.action(), spec.operation(), spec.type(), spec.id(), reason, denied(error)); }
        catch (RuntimeException auditError) { error.addSuppressed(auditError); }
    }
    private static String reason(Throwable error) {
        var status = io.grpc.protobuf.StatusProto.fromThrowable(error);
        if (status != null) for (var detail : status.getDetailsList()) {
            if (detail.is(com.google.rpc.ErrorInfo.class)) try {
                String reason = detail.unpack(com.google.rpc.ErrorInfo.class).getReason();
                if (reason.matches("[A-Z][A-Z0-9_]{1,63}")) return reason;
            } catch (com.google.protobuf.InvalidProtocolBufferException ignored) { }
        }
        for (String getter : new String[] {"reason", "code"}) try {
            var method = error.getClass().getDeclaredMethod(getter); method.setAccessible(true);
            Object value = method.invoke(error);
            if (value instanceof String code && code.matches("[A-Z][A-Z0-9_]{1,63}")) return code;
        } catch (ReflectiveOperationException ignored) { }
        String domainReason = switch (error.getClass().getSimpleName()) {
            case "LoginRejectedException" -> "AUTHENTICATION_REJECTED";
            case "AuthenticationRejectedException" -> "AUTHENTICATION_REQUIRED";
            case "EmployeeConflictException" -> "EMPLOYEE_CONFLICT";
            case "EmployeeNotFoundException" -> "EMPLOYEE_NOT_FOUND";
            case "ProvisioningConflict" -> "IDEMPOTENCY_CONFLICT";
            default -> null;
        };
        if (domainReason != null) return domainReason;
        if (error instanceof org.springframework.security.access.AccessDeniedException) return "ACCESS_DENIED";
        if (error instanceof IllegalArgumentException) return "INVALID_ARGUMENT";
        var grpc = io.grpc.Status.fromThrowable(error).getCode();
        if (grpc != io.grpc.Status.Code.UNKNOWN) return grpc.name();
        return "BUSINESS_OPERATION_FAILED";
    }
    private static boolean denied(Throwable error) {
        for (String getter : new String[] {"status", "statusCode"}) try {
            var method = error.getClass().getDeclaredMethod(getter); method.setAccessible(true);
            Object value = method.invoke(error);
            if (value instanceof Integer status) return status >= 400 && status < 500;
        } catch (ReflectiveOperationException ignored) { }

        if (error instanceof IllegalArgumentException || error instanceof org.springframework.security.access.AccessDeniedException) return true;
        String reason = reason(error);
        if (!reason.equals("BUSINESS_OPERATION_FAILED") && !reason.contains("UNAVAILABLE") && !reason.contains("INTERNAL")) return true;
        return switch (io.grpc.Status.fromThrowable(error).getCode()) {
            case UNAUTHENTICATED, PERMISSION_DENIED, INVALID_ARGUMENT, FAILED_PRECONDITION, ALREADY_EXISTS, NOT_FOUND, ABORTED, RESOURCE_EXHAUSTED -> true;
            default -> false;
        };
    }
    private static String field(Object value, String getter) {
        if (value == null) return null;
        try {
            Object result = value.getClass().getMethod(getter).invoke(value);
            if (getter.equals("getName")) {
                return result instanceof String name && name.matches("[A-Z][A-Z0-9_]{0,63}") ? name : null;
            }
            if (result instanceof java.util.UUID uuid) return uuid.toString();
            if (result instanceof String text) try {
                var uuid = java.util.UUID.fromString(text);
                return uuid.toString().equals(text) && uuid.variant() == 2 ? text : null;
            } catch (IllegalArgumentException invalid) { return null; }
            return null;
        } catch (ReflectiveOperationException ignored) { return null; }
    }
    private static String id(Object value) {
        String result = value == null ? null : value.toString();
        return result != null && result.matches("[A-Za-z0-9._:-]{1,128}") ? result : null;
    }
    private static AuditContext caller(Object value) {
        if (value instanceof String name && name.startsWith("spiffe://")) {
            try { return AuditContext.workload(name); } catch (IllegalArgumentException ignored) { }
        }
        return AuditContext.anonymous("API");
    }
    private record Spec(AuditContext context, String action, String operation, String type, String id) { }
}
