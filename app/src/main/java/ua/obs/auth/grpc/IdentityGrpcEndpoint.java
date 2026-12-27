package ua.obs.auth.grpc;

import com.google.protobuf.Timestamp;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.time.Clock;
import java.time.Instant;
import java.util.function.Supplier;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.ObjectProvider;
import ua.obs.auth.api.v1.*;
import ua.obs.auth.login.ActivationService;
import ua.obs.auth.persistence.IdentityStore;

@Service
public class IdentityGrpcEndpoint extends CustomerIdentityServiceGrpc.CustomerIdentityServiceImplBase {
    private final IdentityStore store;
    private final Clock clock;
    private final ObjectProvider<ActivationService> activation;

    public IdentityGrpcEndpoint(IdentityStore store, Clock clock, ObjectProvider<ActivationService> activation) {
        this.store = store;
        this.clock = clock;
        this.activation = activation;
    }

    @Override
    public void issueActivationGrant(IssueActivationGrantRequest request,
            StreamObserver<IssueActivationGrantResponse> observer) {
        respond(observer, () -> issueActivation(WorkloadAuthorizationInterceptor.CALLER.get(), request));
    }

    @Override
    public void provisionCustomerIdentity(ProvisionCustomerIdentityRequest request,
            StreamObserver<ProvisionCustomerIdentityResponse> observer) {
        respond(observer, () -> provision(WorkloadAuthorizationInterceptor.CALLER.get(), request));
    }

    /** Shared business entry points: transport adapters validate their own authenticated caller first. */
    public ProvisionCustomerIdentityResponse provision(String caller, ProvisionCustomerIdentityRequest request) {
        requireCaller(caller);
        var result = store.provision(caller,
                RequestValidation.requiredText(request.getIdempotencyKey(), 128),
                RequestValidation.requiredText(request.getSourceSystem(), 255),
                RequestValidation.requiredText(request.getSourceSubjectId(), 255));
        return ProvisionCustomerIdentityResponse.newBuilder().setUserId(result.userId().toString())
                .setStatus(result.status()).build();
    }

    public IssueActivationGrantResponse issueActivation(String caller, IssueActivationGrantRequest request) {
        return activationService(caller).issue(caller, request);
    }

    /** Internal Kafka receipt recovery; the gRPC endpoint continues to require a live grant. */
    public IssueActivationGrantResponse issueActivationForOnboarding(String caller, IssueActivationGrantRequest request) {
        return activationService(caller).issueForOnboarding(caller, request);
    }

    private ActivationService activationService(String caller) {
        requireCaller(caller);
        ActivationService service = activation.getIfAvailable();
        if (service == null) throw GrpcErrors.failure(Status.FAILED_PRECONDITION, "ACTIVATION_NOT_CONFIGURED", "Activation is not configured");
        return service;
    }

    private static void requireCaller(String caller) {
        if (caller == null || caller.isBlank())
            throw GrpcErrors.failure(Status.UNAUTHENTICATED, "WORKLOAD_REQUIRED", "Verified workload required");
    }

    @Override
    public void getIdentityStatus(GetIdentityStatusRequest request,
            StreamObserver<GetIdentityStatusResponse> observer) {
        respond(observer, () -> {
            var id = RequestValidation.identifier(request.getUserId());
            var status = store.findIdentityStatus(id).orElseThrow(() ->
                    GrpcErrors.failure(Status.NOT_FOUND, "IDENTITY_NOT_FOUND", "Identity not found"));
            return GetIdentityStatusResponse.newBuilder().setUserId(id.toString()).setStatus(status).build();
        });
    }

    @Override
    public void checkSession(CheckSessionRequest request, StreamObserver<CheckSessionResponse> observer) {
        respond(observer, () -> {
            var userId = RequestValidation.identifier(request.getUserId());
            var sessionId = RequestValidation.identifier(request.getSessionId());
            var session = store.findSession(userId, sessionId);
            if (session.isEmpty()) {
                return CheckSessionResponse.newBuilder().setActive(false)
                        .setDenialReason(SessionDenialReason.SESSION_DENIAL_REASON_INVALID_SESSION).build();
            }
            var snapshot = session.get();
            var denial = snapshot.evaluateAt(clock.instant());
            var result = CheckSessionResponse.newBuilder().setDenialReason(denial)
                    .setActive(denial == SessionDenialReason.SESSION_DENIAL_REASON_NONE);
            if (result.getActive()) {
                result.setExpiresAt(timestamp(snapshot.effectiveExpiry()))
                        .setAuthenticatedAt(timestamp(snapshot.authenticatedAt()));
                if (snapshot.mfaVerifiedAt() != null) {
                    result.setMfaVerifiedAt(timestamp(snapshot.mfaVerifiedAt()));
                }
            }
            return result.build();
        });
    }

    private static Timestamp timestamp(Instant instant) {
        return Timestamp.newBuilder().setSeconds(instant.getEpochSecond()).setNanos(instant.getNano()).build();
    }

    private static <T> void respond(StreamObserver<T> observer, Supplier<T> action) {
        T result;
        try {
            result = action.get();
        } catch (StatusRuntimeException ex) {
            observer.onError(ex);
            return;
        } catch (IdentityStore.ProvisioningConflict ex) {
            observer.onError(GrpcErrors.failure(Status.FAILED_PRECONDITION, "IDEMPOTENCY_CONFLICT", "Idempotency key conflict"));
            return;
        } catch (DataAccessException ex) {
            observer.onError(GrpcErrors.failure(Status.UNAVAILABLE, "IDENTITY_STORE_UNAVAILABLE", "Identity store unavailable"));
            return;
        } catch (RuntimeException ex) {
            observer.onError(GrpcErrors.failure(Status.INTERNAL, "IDENTITY_OPERATION_FAILED", "Identity operation failed"));
            return;
        }
        observer.onNext(result);
        observer.onCompleted();
    }
}
