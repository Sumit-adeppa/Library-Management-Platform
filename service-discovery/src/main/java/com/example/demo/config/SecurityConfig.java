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

@Configuration(proxyBeanMethods = false)
public class SecurityConfig {

    private static final int MIN_PASSWORD_LENGTH = 32;

    @Bean
    PasswordEncoder discoveryPasswordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    UserDetailsService discoveryUserDetailsService(
            @Value("${app.discovery.username}") String username,
            @Value("${app.discovery.password}") String password,
            @Value("${app.environment:development}") String environment,
            @Value("${server.ssl.enabled:false}") boolean tlsEnabled,
            @Value("${server.ssl.key-store:}") String keyStore,
            @Value("${eureka.client.service-url.defaultZone:http://localhost:8761/eureka/}") String registryUrl,
            PasswordEncoder discoveryPasswordEncoder) {
        if (username == null || username.isBlank()
                || password == null
                || password.length() < MIN_PASSWORD_LENGTH
                || password.startsWith("replace_with_")
                || "CHANGE_ME".equals(password)) {
            throw new IllegalStateException(
                    "EUREKA_USERNAME and EUREKA_PASSWORD must be configured; use a random password of at least 32 characters.");
        }

        if ("production".equalsIgnoreCase(environment)
                && (!tlsEnabled || keyStore == null || keyStore.isBlank()
                || registryUrl == null || !registryUrl.startsWith("https://"))) {
            throw new IllegalStateException(
                    "Production Eureka requires TLS, a configured key store, and an HTTPS registry URL.");
        }

        return new InMemoryUserDetailsManager(
                User.withUsername(username.trim())
                        .password(discoveryPasswordEncoder.encode(password))
                        .roles("DISCOVERY_CLIENT")
                        .build());
    }

    @Bean
    SecurityFilterChain discoverySecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.ignoringRequestMatchers("/eureka/**"))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(Customizer.withDefaults())
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.GET, "/actuator/health").permitAll()
                        .anyRequest().authenticated());

        return http.build();
    }
}
