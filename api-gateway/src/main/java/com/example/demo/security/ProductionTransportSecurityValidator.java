package com.example.demo.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Refuses unencrypted Redis or Eureka connections in production.
 */
@Component
public class ProductionTransportSecurityValidator {
    public ProductionTransportSecurityValidator(
            @Value("${app.environment:development}") String environment,
            @Value("${eureka.client.service-url.defaultZone}") String eurekaUrl,
            @Value("${spring.data.redis.ssl.enabled:false}") boolean redisTlsEnabled,
            @Value("${spring.data.redis.password:}") String redisPassword) {
        String normalizedEnvironment = validateEnvironment(environment);
        if ("production".equals(normalizedEnvironment)
                && (!isHttps(eurekaUrl) || !redisTlsEnabled
                || redisPassword == null || redisPassword.isBlank())) {
            throw new IllegalStateException(
                    "Production API Gateway requires HTTPS Eureka and TLS-authenticated Redis.");
        }
    }

    private static String validateEnvironment(String environment) {
        if (environment == null) {
            throw new IllegalStateException("APP_ENV must be explicitly set to development or production.");
        }
        String normalized = environment.trim().toLowerCase(java.util.Locale.ROOT);
        if (!"development".equals(normalized) && !"production".equals(normalized)) {
            throw new IllegalStateException("APP_ENV must be explicitly set to development or production.");
        }
        return normalized;
    }

    private boolean isHttps(String value) {
        return value != null && value.regionMatches(true, 0, "https://", 0, 8);
    }
}
