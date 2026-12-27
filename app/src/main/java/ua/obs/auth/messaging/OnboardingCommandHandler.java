package ua.obs.auth.messaging;

import com.google.protobuf.InvalidProtocolBufferException;
import io.grpc.StatusRuntimeException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Import;
import org.springframework.stereotype.Component;
import ua.obs.auth.api.v1.*;
import ua.obs.auth.grpc.IdentityGrpcEndpoint;
import ua.obs.auth.grpc.WorkloadAccessProperties;
import ua.obs.auth.persistence.IdentityStore;
import ua.obs.messaging.*;

/** Authenticated Kafka commands share the same durable business receipts as gRPC. */
@Component
@Import(MessagingConfiguration.class)
@ConditionalOnProperty(name="obs.messaging.enabled", havingValue="true")
public class OnboardingCommandHandler implements MessageHandler {
    private final IdentityGrpcEndpoint identities;
    private final WorkloadAccessProperties permissions;
    private final String caller;
    public OnboardingCommandHandler(IdentityGrpcEndpoint identities, WorkloadAccessProperties permissions,
            @Value("${auth-onboarding.caller:}") String caller) {
        if (!spiffe(caller)) throw new IllegalArgumentException("AUTH_ONBOARDING_CALLER_REQUIRED");
        this.identities=identities; this.permissions=permissions; this.caller=caller;
    }
    @Override public MessageResult handle(ReliableMessage message, byte[] body) {
        if (!"onboarding".equals(message.source()) || !"auth".equals(message.target()) || !"COMMAND".equals(message.outcome()))
            return MessageResult.rejected("COMMAND_ROUTE_DENIED");
        try {
            return switch (message.operation()) {
                case "AUTH_PROVISION" -> {
                    if (!permissions.provisioningCallers().contains(caller)) yield MessageResult.rejected("WORKLOAD_ACCESS_DENIED");
                    var request = ProvisionCustomerIdentityRequest.parseFrom(body);
                    if (!message.commandId().equals(request.getIdempotencyKey())) yield MessageResult.rejected("IDEMPOTENCY_KEY_MISMATCH");
                    yield MessageResult.success(identities.provision(caller,request).toByteArray());
                }
                case "AUTH_ACTIVATION" -> {
                    if (!permissions.activationCallers().contains(caller)) yield MessageResult.rejected("WORKLOAD_ACCESS_DENIED");
                    var request = IssueActivationGrantRequest.parseFrom(body);
                    if (!message.commandId().equals(request.getIdempotencyKey())) yield MessageResult.rejected("IDEMPOTENCY_KEY_MISMATCH");
                    yield MessageResult.success(identities.issueActivationForOnboarding(caller,request).toByteArray());
                }
                default -> MessageResult.rejected("COMMAND_OPERATION_UNSUPPORTED");
            };
        } catch (InvalidProtocolBufferException ex) { return MessageResult.rejected("COMMAND_PAYLOAD_INVALID"); }
        catch (IdentityStore.ProvisioningConflict ex) { return MessageResult.rejected("IDEMPOTENCY_CONFLICT"); }
        catch (StatusRuntimeException ex) {
            if (permanent(ex.getStatus().getCode())) return MessageResult.rejected("AUTH_"+ex.getStatus().getCode().name());
            throw new IllegalStateException("AUTH_COMMAND_RETRY");
        } catch (RuntimeException ex) { throw new IllegalStateException("AUTH_COMMAND_RETRY"); }
    }
    private static boolean spiffe(String caller) {
        try {
            var uri = java.net.URI.create(caller);
            return caller.length() <= 512 && "spiffe".equals(uri.getScheme()) && uri.getHost() != null
                    && uri.getUserInfo() == null && uri.getPort() == -1 && uri.getQuery() == null && uri.getFragment() == null;
        } catch (RuntimeException ex) { return false; }
    }
    private static boolean permanent(io.grpc.Status.Code code) {
        return switch (code) {
            case INVALID_ARGUMENT, FAILED_PRECONDITION, NOT_FOUND, ALREADY_EXISTS, PERMISSION_DENIED, UNAUTHENTICATED, OUT_OF_RANGE, UNIMPLEMENTED -> true;
            default -> false;
        };
    }
}
