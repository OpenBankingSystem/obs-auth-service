package ua.obs.auth.messaging;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import io.grpc.Status;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.junit.jupiter.api.Test;
import ua.obs.auth.api.v1.*;
import ua.obs.auth.grpc.IdentityGrpcEndpoint;
import ua.obs.auth.grpc.WorkloadAccessProperties;
import ua.obs.messaging.*;

class OnboardingCommandHandlerTest {
    static final String CALLER="spiffe://obs.test/onboarding";
    final IdentityGrpcEndpoint identities=mock(IdentityGrpcEndpoint.class);
    final WorkloadAccessProperties permissions=new WorkloadAccessProperties(Set.of(CALLER),Set.of(),Set.of(),Set.of(CALLER));
    final OnboardingCommandHandler handler=new OnboardingCommandHandler(identities,permissions,CALLER);
    @Test void preservesTypedProvisionCommandAndDurableIdempotencyKey() throws Exception {
        var command=command("AUTH_PROVISION");
        var request=ProvisionCustomerIdentityRequest.newBuilder().setIdempotencyKey(command.commandId()).setSourceSystem("legacy").setSourceSubjectId("employee-1").build();
        var response=ProvisionCustomerIdentityResponse.newBuilder().setUserId(ReliableMessages.newId().toString()).setStatus(IdentityStatus.IDENTITY_STATUS_PENDING_ACTIVATION).build();
        when(identities.provision(CALLER,request)).thenReturn(response);
        var result=handler.handle(command,request.toByteArray());
        assertThat(result.outcome()).isEqualTo("SUCCESS");
        assertThat(ProvisionCustomerIdentityResponse.parseFrom(result.body())).isEqualTo(response);
        verify(identities).provision(CALLER,request);
    }
    @Test void deniesMissingAllowlistAndMismatchedIdempotencyWithoutDomainMutation() {
        var denied=new OnboardingCommandHandler(identities,new WorkloadAccessProperties(Set.of(),Set.of(),Set.of(),Set.of()),CALLER);
        assertThat(denied.handle(command("AUTH_PROVISION"),new byte[0]).outcome()).isEqualTo("REJECTED");
        assertThat(handler.handle(command("AUTH_PROVISION"),ProvisionCustomerIdentityRequest.newBuilder().setIdempotencyKey("other").build().toByteArray()).outcome()).isEqualTo("REJECTED");
        verifyNoInteractions(identities);
    }
    @Test void terminalBusinessRejectionIsSafeButInfrastructureFailureRetries() {
        var command=command("AUTH_PROVISION");
        var request=ProvisionCustomerIdentityRequest.newBuilder().setIdempotencyKey(command.commandId()).build();
        when(identities.provision(CALLER,request)).thenThrow(Status.INVALID_ARGUMENT.withDescription("private input").asRuntimeException());
        assertThat(new String(handler.handle(command,request.toByteArray()).body(),StandardCharsets.UTF_8)).isEqualTo("AUTH_INVALID_ARGUMENT");
        doThrow(Status.UNAVAILABLE.withDescription("private DB text").asRuntimeException()).when(identities).provision(CALLER,request);
        assertThatThrownBy(() -> handler.handle(command,request.toByteArray())).hasMessage("AUTH_COMMAND_RETRY").hasNoCause();
    }
    @Test void activationReturnsSecretOnlyInBinaryResultForEncryptedRelay() throws Exception {
        var command=command("AUTH_ACTIVATION");
        var request=IssueActivationGrantRequest.newBuilder().setIdempotencyKey(command.commandId()).build();
        when(identities.issueActivationForOnboarding(CALLER,request)).thenReturn(IssueActivationGrantResponse.newBuilder().setActivationSecret("one-time-secret").build());
        var result=handler.handle(command,request.toByteArray());
        assertThat(IssueActivationGrantResponse.parseFrom(result.body()).getActivationSecret()).isEqualTo("one-time-secret");
        assertThat(result.toString()).doesNotContain("one-time-secret");
    }
    static ReliableMessage command(String operation) {
        var id=ReliableMessages.newId().toString(); return new ReliableMessage(id,ReliableMessages.newId().toString(),id,"onboarding","auth",operation,"COMMAND","");
    }
}
