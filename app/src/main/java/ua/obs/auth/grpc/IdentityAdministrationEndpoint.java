package ua.obs.auth.grpc;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.function.Supplier;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;
import ua.obs.auth.api.v1.*;
import ua.obs.auth.persistence.IdentityAdministrationStore;

@Service
public class IdentityAdministrationEndpoint extends CustomerIdentityAdministrationServiceGrpc.CustomerIdentityAdministrationServiceImplBase {
    private final IdentityAdministrationStore store;
    public IdentityAdministrationEndpoint(IdentityAdministrationStore store) { this.store = store; }
    @Override public void getIdentity(GetIdentityRequest request, StreamObserver<CustomerIdentity> observer) {
        respond(observer, () -> store.get(request.getUserId()));
    }
    @Override public void setIdentityStatus(SetIdentityStatusRequest request, StreamObserver<CustomerIdentity> observer) {
        respond(observer, () -> store.setStatus(WorkloadAuthorizationInterceptor.CALLER.get(), request));
    }
    private static <T> void respond(StreamObserver<T> observer, Supplier<T> action) {
        try { var result = action.get(); observer.onNext(result); observer.onCompleted(); }
        catch (StatusRuntimeException e) { observer.onError(e); }
        catch (DataAccessException e) { observer.onError(GrpcErrors.failure(Status.UNAVAILABLE, "IDENTITY_STORE_UNAVAILABLE", "Identity store unavailable")); }
        catch (RuntimeException e) { observer.onError(GrpcErrors.failure(Status.INTERNAL, "IDENTITY_OPERATION_FAILED", "Identity operation failed")); }
    }
}
