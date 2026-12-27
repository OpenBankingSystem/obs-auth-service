package ua.obs.auth.login;

import java.time.Clock;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import ua.obs.auth.domain.UuidV7Generator;

@Configuration(proxyBeanMethods = false)
public class LoginConfiguration {
    @Bean
    org.springframework.security.core.userdetails.UserDetailsService noBasicAuthenticationUsers() {
        return username -> { throw new org.springframework.security.core.userdetails.UsernameNotFoundException("Unsupported authentication mechanism"); };
    }
    @Bean
    SecurityFilterChain externalApiSecurity(HttpSecurity http) throws Exception {
        var csrfCookies = CookieCsrfTokenRepository.withHttpOnlyFalse();
        csrfCookies.setCookieName("__Host-obs-xsrf");
        csrfCookies.setCookiePath("/");
        csrfCookies.setCookieCustomizer(cookie -> cookie.secure(true).sameSite("Strict"));
        return http.authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
                .csrf(csrf -> csrf.csrfTokenRepository(csrfCookies))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(AbstractHttpConfigurer::disable).formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable).requestCache(AbstractHttpConfigurer::disable).build();
    }

    @Bean
    @ConditionalOnProperty(name = "auth.login.enabled", havingValue = "true")
    UuidReferenceCodec uuidReferences(LoginProperties properties) {
        return new UuidReferenceCodec(properties.activeReferenceKey(), properties.referenceKeys());
    }

    @Bean
    @ConditionalOnProperty(name = "auth.login.enabled", havingValue = "true")
    @DependsOnDatabaseInitialization
    AccessTokenIssuer accessTokens(LoginProperties properties, Clock clock, UuidV7Generator ids,
            UuidReferenceCodec references, JwtKeyBindings bindings) {
        var issuer = new AccessTokenIssuer(properties, clock, ids, references);
        bindings.register(properties.issuer(), issuer.verificationKeys());
        return issuer;
    }
}
