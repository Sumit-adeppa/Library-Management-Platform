package com.example.demo.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Refuses insecure service-discovery or inbound transport settings in production.
 * The keystore itself is loaded and validated by Spring Boot's server SSL setup.
 */
@Component
public class ProductionTransportSecurityValidator {
    public ProductionTransportSecurityValidator(
            @Value("${app.environment:development}") String environment,
            @Value("${eureka.client.service-url.defaultZone}") String eurekaUrl,
            @Value("${server.ssl.enabled:false}") boolean tlsEnabled,
            @Value("${server.ssl.key-store:}") String keyStore,
            @Value("${eureka.instance.secure-port-enabled:false}") boolean secureInstance) {
        if ("production".equalsIgnoreCase(environment)
                && (!isHttps(eurekaUrl) || !tlsEnabled
                || keyStore == null || keyStore.isBlank() || !secureInstance)) {
            throw new IllegalStateException(
                    "Production Identity Service requires HTTPS to Eureka and an HTTPS service instance keystore.");
        }
    }

    private boolean isHttps(String value) {
        return value != null && value.regionMatches(true, 0, "https://", 0, 8);
    }
}
