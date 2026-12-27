package ua.obs.auth.grpc;

import java.util.Set;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;

class WorkloadAdministrationPolicyTest {
    @Test void readerAndProvisionerCannotAdministerCustomerIdentitiesWithoutExplicitAllowlist() {
        String caller = "spiffe://obs.test/profile-reader";
        var guard = new WorkloadAuthorizationInterceptor(new WorkloadAccessProperties(Set.of(caller), Set.of(caller), Set.of(caller), Set.of(caller)));
        assertThat(guard.isAllowed(caller, "obs.auth.v1.CustomerIdentityService/GetIdentityStatus")).isTrue();
        assertThat(guard.isAllowed(caller, "obs.auth.v1.CustomerIdentityAdministrationService/GetIdentity")).isFalse();
        assertThat(guard.isAllowed(caller, "obs.auth.v1.CustomerIdentityAdministrationService/SetIdentityStatus")).isFalse();
        var explicit = new WorkloadAuthorizationInterceptor(new WorkloadAccessProperties(Set.of(), Set.of(), Set.of(), Set.of(), Set.of(caller)));
        assertThat(explicit.isAllowed(caller, "obs.auth.v1.CustomerIdentityAdministrationService/SetIdentityStatus")).isTrue();
        assertThat(explicit.isAllowed(caller, "obs.auth.v1.CustomerIdentityAdministrationService/DeleteIdentity")).isFalse();
    }
}
