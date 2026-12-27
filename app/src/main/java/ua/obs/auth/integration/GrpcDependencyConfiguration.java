package ua.obs.auth.integration;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.grpc.client.GrpcChannelFactory;
import ua.obs.mfa.api.v1.AuthenticationChallengeServiceGrpc;
import ua.obs.antifraud.api.v1.AuthenticationRiskServiceGrpc;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;
import ua.obs.access.api.v1.CorporateProfileAccessServiceGrpc;

@Configuration(proxyBeanMethods = false)
public class GrpcDependencyConfiguration {
    @Bean
    AuthenticationChallengeServiceGrpc.AuthenticationChallengeServiceBlockingStub mfaClient(GrpcChannelFactory channels) {
        return AuthenticationChallengeServiceGrpc.newBlockingStub(channels.createChannel("mfa"));
    }

    @Bean
    AuthenticationRiskServiceGrpc.AuthenticationRiskServiceBlockingStub riskClient(GrpcChannelFactory channels) {
        return AuthenticationRiskServiceGrpc.newBlockingStub(channels.createChannel("anti-fraud"));
    }

    @Bean
    SecurityEventServiceGrpc.SecurityEventServiceBlockingStub securityEventClient(GrpcChannelFactory channels) {
        return SecurityEventServiceGrpc.newBlockingStub(channels.createChannel("anti-fraud"));
    }

    @Bean
    CorporateProfileAccessServiceGrpc.CorporateProfileAccessServiceBlockingStub accessClient(GrpcChannelFactory channels) {
        return CorporateProfileAccessServiceGrpc.newBlockingStub(channels.createChannel("access"));
    }
}
