package com.example.demo.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Requires encrypted Redis and Eureka connections when the Gateway runs
 * in production. Network ingress policy is still configured outside the app.
 */
@Component
public class ProductionTransportSecurityValidator {
    public ProductionTransportSecurityValidator(
            @Value("${app.environment:development}") String environment,
            @Value("${eureka.client.service-url.defaultZone}") String eurekaUrl,
            @Value("${spring.data.redis.ssl.enabled:false}") boolean redisTlsEnabled,
            @Value("${spring.data.redis.password:}") String redisPassword) {
        if ("production".equalsIgnoreCase(environment)
                && (!isHttps(eurekaUrl) || !redisTlsEnabled
                || redisPassword == null || redisPassword.isBlank())) {
            throw new IllegalStateException(
                    "Production API Gateway requires HTTPS Eureka and TLS-authenticated Redis.");
        }
    }

    private boolean isHttps(String value) {
        return value != null && value.regionMatches(true, 0, "https://", 0, 8);
    }
}
