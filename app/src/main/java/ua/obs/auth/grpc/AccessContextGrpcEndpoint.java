package ua.obs.auth.grpc;

import com.google.protobuf.Timestamp;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import java.time.Clock;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import ua.obs.auth.api.v1.*;
import ua.obs.auth.login.AccessTokenIssuer;
import ua.obs.auth.login.AuthenticationWorkflow;
import ua.obs.auth.login.LoginRejected;

@Service
@ConditionalOnProperty(name = "auth.login.enabled", havingValue = "true")
public class AccessContextGrpcEndpoint extends AccessContextServiceGrpc.AccessContextServiceImplBase {
    private final AuthenticationWorkflow workflow;
    private final Clock clock;

    public AccessContextGrpcEndpoint(AuthenticationWorkflow workflow, Clock clock) {
        this.workflow = workflow;
        this.clock = clock;
    }

    @Override
    public void resolveAccessContext(ResolveAccessContextRequest request, StreamObserver<ResolveAccessContextResponse> observer) {
        try {
            RequestValidation.requiredText(request.getAccessToken(), 8192);
            String audience = request.getExpectedAudience();
            if (!AccessTokenIssuer.PROFILE_AUDIENCE.equals(audience) && !AccessTokenIssuer.CORPORATE_AUDIENCE.equals(audience)) {
                throw GrpcErrors.failure(Status.INVALID_ARGUMENT, "INVALID_AUDIENCE", "Unsupported client audience");
            }
            var context = workflow.currentContext(request.getAccessToken(), audience);
            var now = clock.instant();
            var result = ResolveAccessContextResponse.newBuilder().setUserId(context.userId().toString())
                    .setSessionId(context.sessionId().toString()).setAssurancePolicy(context.assurancePolicy())
                    .setEvaluatedAt(Timestamp.newBuilder().setSeconds(now.getEpochSecond()).setNanos(now.getNano()));
            if (context.profileId() != null) {
                result.setProfileId(context.profileId().toString()).setLegalEntityId(context.legalEntityId().toString());
            }
            observer.onNext(result.build());
            observer.onCompleted();
        } catch (LoginRejected ex) {
            observer.onError(GrpcErrors.failure(Status.UNAUTHENTICATED, "ACCESS_TOKEN_REJECTED", "Access token rejected"));
        } catch (io.grpc.StatusRuntimeException ex) {
            observer.onError(ex);
        } catch (RuntimeException ex) {
            observer.onError(GrpcErrors.failure(Status.UNAVAILABLE, "ACCESS_CONTEXT_UNAVAILABLE", "Access context unavailable"));
        }
    }
}
