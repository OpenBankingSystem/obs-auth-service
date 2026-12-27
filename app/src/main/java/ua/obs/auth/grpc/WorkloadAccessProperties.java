package ua.obs.auth.grpc;

import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("auth.grpc")
public record WorkloadAccessProperties(Set<String> provisioningCallers,
        Set<String> identityReaders, Set<String> sessionReaders, Set<String> activationCallers, Set<String> identityAdministrators) {
    public WorkloadAccessProperties(Set<String> provisioningCallers, Set<String> identityReaders,
            Set<String> sessionReaders, Set<String> activationCallers) {
        this(provisioningCallers, identityReaders, sessionReaders, activationCallers, null);
    }
    @org.springframework.boot.context.properties.bind.ConstructorBinding
    public WorkloadAccessProperties {
        provisioningCallers = provisioningCallers == null ? Set.of() : Set.copyOf(provisioningCallers);
        identityReaders = identityReaders == null ? Set.of() : Set.copyOf(identityReaders);
        sessionReaders = sessionReaders == null ? Set.of() : Set.copyOf(sessionReaders);
        activationCallers = activationCallers == null ? Set.of() : Set.copyOf(activationCallers);
        identityAdministrators = identityAdministrators == null ? Set.of() : Set.copyOf(identityAdministrators);
    }
}
