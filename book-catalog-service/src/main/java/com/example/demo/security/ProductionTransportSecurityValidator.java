package com.example.demo.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class ProductionTransportSecurityValidator {
    public ProductionTransportSecurityValidator(
            @Value("${app.environment:development}") String environment,
            @Value("${eureka.client.service-url.defaultZone}") String eurekaUrl,
            @Value("${server.ssl.enabled:false}") boolean tlsEnabled,
            @Value("${server.ssl.key-store:}") String keyStore,
            @Value("${eureka.instance.secure-port-enabled:false}") boolean secureInstance,
            @Value("${eureka.instance.non-secure-port-enabled:true}") boolean nonSecurePortEnabled,
            @Value("${spring.datasource.hikari.jdbc-url:${spring.datasource.url}}") String datasourceUrl,
            @Value("${spring.datasource.hikari.data-source-properties.sslmode:}") String hikariSslMode,
            @Value("${spring.flyway.url:}") String flywayUrl,
            @Value("${spring.flyway.jdbc-properties.sslmode:}") String flywaySslMode) {
        if ("production".equalsIgnoreCase(environment)
                && (!isHttps(eurekaUrl) || !tlsEnabled
                || keyStore == null || keyStore.isBlank() || !secureInstance
                || nonSecurePortEnabled || !usesPostgresVerifyFull(datasourceUrl)
                || (hikariSslMode != null && !hikariSslMode.isBlank() && !"verify-full".equalsIgnoreCase(hikariSslMode.trim()))
                || (flywayUrl != null && !flywayUrl.isBlank() && !usesPostgresVerifyFull(flywayUrl))
                || (flywaySslMode != null && !flywaySslMode.isBlank() && !"verify-full".equalsIgnoreCase(flywaySslMode.trim())))) {
            throw new IllegalStateException(
                    "Production Book Catalog Service requires HTTPS Eureka, a secure-only TLS service port, and PostgreSQL sslmode=verify-full.");
        }
    }
    static boolean usesPostgresVerifyFull(String jdbcUrl) {
        if (jdbcUrl == null || !jdbcUrl.regionMatches(true, 0, "jdbc:postgresql://", 0, 18)) return false;
        int queryStart = jdbcUrl.indexOf('?');
        if (queryStart < 0 || queryStart == jdbcUrl.length() - 1) return false;
        int sslModeCount = 0;
        String effectiveSslMode = null;
        try {
            for (String parameter : jdbcUrl.substring(queryStart + 1).split("&", -1)) {
                int separator = parameter.indexOf('=');
                if (separator < 0) continue;
                String key = java.net.URLDecoder.decode(parameter.substring(0, separator), java.nio.charset.StandardCharsets.UTF_8);
                if ("sslmode".equalsIgnoreCase(key)) {
                    sslModeCount++;
                    effectiveSslMode = java.net.URLDecoder.decode(parameter.substring(separator + 1), java.nio.charset.StandardCharsets.UTF_8);
                }
            }
        } catch (IllegalArgumentException invalidEncoding) {
            return false;
        }
        // Reject duplicate query keys because pgJDBC applies them in sequence.
        return sslModeCount == 1 && "verify-full".equalsIgnoreCase(effectiveSslMode);
    }
    private boolean isHttps(String value) {
        return value != null && value.regionMatches(true, 0, "https://", 0, 8);
    }
}
