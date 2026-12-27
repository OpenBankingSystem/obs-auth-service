package ua.obs.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import ua.obs.tls.HybridTls;

@SpringBootApplication(excludeName = "org.springframework.boot.grpc.server.autoconfigure.security.GrpcSecurityAutoConfiguration")
@ConfigurationPropertiesScan
public class AuthApplication {
    public static void main(String[] args) {
        HybridTls.require();
        SpringApplication.run(AuthApplication.class, args);
    }
}
