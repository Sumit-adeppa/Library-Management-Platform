package com.example.demo.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Refuses insecure transport settings when Identity Service runs in production. */
@Component
public class ProductionTransportSecurityValidator {
    public ProductionTransportSecurityValidator(
            @Value("${app.environment:development}") String environment,
            @Value("${eureka.client.service-url.defaultZone}") String eurekaUrl,
            @Value("${server.ssl.enabled:false}") boolean tlsEnabled,
            @Value("${server.ssl.key-store:}") String keyStore,
            @Value("${eureka.instance.secure-port-enabled:false}") boolean secureInstance,
            @Value("${eureka.instance.non-secure-port-enabled:true}") boolean nonSecurePortEnabled,
            @Value("${spring.data.redis.ssl.enabled:false}") boolean redisTlsEnabled,
            @Value("${spring.data.redis.password:}") String redisPassword,
            @Value("${spring.datasource.url}") String datasourceUrl,
            @Value("${app.jwt.refresh-cookie-secure:false}") boolean refreshCookieSecure) {
        if ("production".equalsIgnoreCase(environment)
                && (!isHttps(eurekaUrl) || !tlsEnabled
                || keyStore == null || keyStore.isBlank() || !secureInstance
                || nonSecurePortEnabled || !redisTlsEnabled
                || redisPassword == null || redisPassword.isBlank()
                || !usesPostgresVerifyFull(datasourceUrl)
                || !refreshCookieSecure)) {
            throw new IllegalStateException(
                    "Production Identity Service requires HTTPS Eureka, secure-only service TLS, authenticated TLS Redis, PostgreSQL sslmode=verify-full, and Secure refresh cookies.");
        }
    }

    static boolean usesPostgresVerifyFull(String jdbcUrl) {
        if (jdbcUrl == null || !jdbcUrl.regionMatches(true, 0, "jdbc:postgresql://", 0, 18)) return false;
        int queryStart = jdbcUrl.indexOf('?');
        if (queryStart < 0 || queryStart == jdbcUrl.length() - 1) return false;
        for (String parameter : jdbcUrl.substring(queryStart + 1).split("&")) {
            String[] pair = parameter.split("=", 2);
            if (pair.length == 2 && "sslmode".equalsIgnoreCase(pair[0])
                    && "verify-full".equalsIgnoreCase(pair[1])) return true;
        }
        return false;
    }

    private boolean isHttps(String value) {
        return value != null && value.regionMatches(true, 0, "https://", 0, 8);
    }
}
