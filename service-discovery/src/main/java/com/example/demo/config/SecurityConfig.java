package com.example.demo.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.IpAddressMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.ArrayList;
import java.util.List;

@Configuration(proxyBeanMethods = false)
public class SecurityConfig {
    private static final int MIN_PASSWORD_LENGTH = 32;

    @Bean
    PasswordEncoder discoveryPasswordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    RequestMatcher discoveryClientAllowlist(
            @Value("${app.discovery.allowed-client-cidrs:}") String allowedClientCidrs) {
        return createClientNetworkMatcher(allowedClientCidrs);
    }

    public static RequestMatcher createClientNetworkMatcher(String configuredCidrs) {
        if (configuredCidrs == null || configuredCidrs.isBlank()) {
            return request -> true; // Local development only; production startup rejects an empty list.
        }
        List<IpAddressMatcher> matchers = new ArrayList<>();
        for (String value : configuredCidrs.split(",")) {
            String cidr = value.trim();
            if (!cidr.isEmpty()) {
                matchers.add(new IpAddressMatcher(cidr));
            }
        }
        if (matchers.isEmpty()) {
            throw new IllegalArgumentException("EUREKA_ALLOWED_CLIENT_CIDRS must contain at least one CIDR.");
        }
        return request -> matchers.stream().anyMatch(matcher -> matcher.matches(request));
    }

    @Bean
    UserDetailsService discoveryUserDetailsService(
            @Value("${app.discovery.username}") String username,
            @Value("${app.discovery.password}") String password,
            @Value("${app.environment:development}") String environment,
            @Value("${server.ssl.enabled:false}") boolean tlsEnabled,
            @Value("${server.ssl.key-store:}") String keyStore,
            @Value("${eureka.client.service-url.defaultZone:http://localhost:8761/eureka/}") String registryUrl,
            @Value("${app.discovery.allowed-client-cidrs:}") String allowedClientCidrs,
            PasswordEncoder discoveryPasswordEncoder) {
        if (username == null || username.isBlank()
                || password == null
                || password.length() < MIN_PASSWORD_LENGTH
                || password.startsWith("replace_with_")
                || "CHANGE_ME".equals(password)) {
            throw new IllegalStateException(
                    "EUREKA_USERNAME and EUREKA_PASSWORD must be configured; use a random password of at least 32 characters.");
        }

        String normalizedEnvironment = validateEnvironment(environment);
        if ("production".equals(normalizedEnvironment)) {
            if (!tlsEnabled || keyStore == null || keyStore.isBlank()
                    || registryUrl == null || !registryUrl.startsWith("https://")) {
                throw new IllegalStateException(
                        "Production Eureka requires TLS, a configured key store, and an HTTPS registry URL.");
            }
            if (allowedClientCidrs == null || allowedClientCidrs.isBlank()) {
                throw new IllegalStateException(
                        "EUREKA_ALLOWED_CLIENT_CIDRS must restrict registry access to private service-network clients in production.");
            }
            createClientNetworkMatcher(allowedClientCidrs); // Validate CIDR syntax at startup.
        }

        return new InMemoryUserDetailsManager(
                User.withUsername(username.trim())
                        .password(discoveryPasswordEncoder.encode(password))
                        .roles("DISCOVERY_CLIENT")
                        .build());
    }

    static String validateEnvironment(String environment) {
        if (environment == null) {
            throw new IllegalStateException("APP_ENV must be explicitly set to development or production.");
        }
        String normalized = environment.trim().toLowerCase(java.util.Locale.ROOT);
        if (!"development".equals(normalized) && !"production".equals(normalized)) {
            throw new IllegalStateException("APP_ENV must be explicitly set to development or production.");
        }
        return normalized;
    }

    @Bean
    SecurityFilterChain discoverySecurityFilterChain(
            HttpSecurity http,
            RequestMatcher discoveryClientAllowlist,
            @Value("${app.environment:development}") String environment) throws Exception {
        String normalizedEnvironment = validateEnvironment(environment);
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/eureka/**"))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(Customizer.withDefaults())
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> {
                    auth.requestMatchers(HttpMethod.GET, "/actuator/health").permitAll();
                    if ("production".equals(normalizedEnvironment)) {
                        auth.requestMatchers(discoveryClientAllowlist).authenticated();
                        auth.anyRequest().denyAll();
                    } else {
                        auth.anyRequest().authenticated();
                    }
                });
        return http.build();
    }
}
