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
            @Value("${spring.datasource.hikari.jdbc-url:${spring.datasource.url}}") String datasourceUrl,
            @Value("${app.jwt.refresh-cookie-secure:false}") boolean refreshCookieSecure,
            @Value("${spring.datasource.hikari.data-source-properties.sslmode:}") String hikariSslMode,
            @Value("${spring.flyway.url:}") String flywayUrl,
            @Value("${spring.flyway.jdbc-properties.sslmode:}") String flywaySslMode,
            @Value("${spring.datasource.hikari.data-source-properties.sslfactory:}") String hikariSslFactory,
            @Value("${spring.datasource.hikari.data-source-properties.sslfactoryarg:}") String hikariSslFactoryArg,
            @Value("${spring.datasource.hikari.data-source-properties.sslhostnameverifier:}") String hikariSslHostnameVerifier,
            @Value("${spring.flyway.jdbc-properties.sslfactory:}") String flywaySslFactory,
            @Value("${spring.flyway.jdbc-properties.sslfactoryarg:}") String flywaySslFactoryArg,
            @Value("${spring.flyway.jdbc-properties.sslhostnameverifier:}") String flywaySslHostnameVerifier) {
        String normalizedEnvironment = validateEnvironment(environment);
        if ("production".equals(normalizedEnvironment)
                && (!isHttps(eurekaUrl) || !tlsEnabled
                || keyStore == null || keyStore.isBlank() || !secureInstance
                || nonSecurePortEnabled || !redisTlsEnabled
                || redisPassword == null || redisPassword.isBlank()
                || !usesPostgresVerifyFull(datasourceUrl)
                || (isConfigured(hikariSslMode) && !"verify-full".equalsIgnoreCase(hikariSslMode.trim()))
                || hasCustomSslOverrides(hikariSslFactory, hikariSslFactoryArg, hikariSslHostnameVerifier)
                || (isConfigured(flywayUrl) && !usesPostgresVerifyFull(flywayUrl))
                || (isConfigured(flywaySslMode) && !"verify-full".equalsIgnoreCase(flywaySslMode.trim()))
                || hasCustomSslOverrides(flywaySslFactory, flywaySslFactoryArg, flywaySslHostnameVerifier)
                || !refreshCookieSecure)) {
            throw new IllegalStateException(
                    "Production Identity Service requires HTTPS Eureka, secure-only service TLS, authenticated TLS Redis, PostgreSQL verify-full without custom SSL factories/hostname verifiers, and Secure refresh cookies.");
        }
    }

    static boolean usesPostgresVerifyFull(String jdbcUrl) {
        if (jdbcUrl == null || !jdbcUrl.regionMatches(true, 0, "jdbc:postgresql://", 0, 18)) {
            return false;
        }
        int queryStart = jdbcUrl.indexOf('?');
        if (queryStart < 0 || queryStart == jdbcUrl.length() - 1) {
            return false;
        }

        int sslModeCount = 0;
        String effectiveSslMode = null;
        try {
            for (String parameter : jdbcUrl.substring(queryStart + 1).split("&", -1)) {
                int separator = parameter.indexOf('=');
                String rawKey = separator < 0 ? parameter : parameter.substring(0, separator);
                String key = java.net.URLDecoder.decode(rawKey, java.nio.charset.StandardCharsets.UTF_8)
                        .toLowerCase(java.util.Locale.ROOT);
                String value = separator < 0 ? "" : java.net.URLDecoder.decode(
                        parameter.substring(separator + 1), java.nio.charset.StandardCharsets.UTF_8);

                // pgJDBC allows a custom factory or hostname verifier to replace
                // normal certificate/hostname validation, even with verify-full.
                if ("sslfactory".equals(key)
                        || "sslfactoryarg".equals(key)
                        || "sslhostnameverifier".equals(key)) {
                    return false;
                }
                if ("sslmode".equals(key)) {
                    sslModeCount++;
                    effectiveSslMode = value;
                }
            }
        } catch (IllegalArgumentException invalidEncoding) {
            return false;
        }

        // Reject duplicate query keys because pgJDBC applies them in sequence.
        return sslModeCount == 1 && "verify-full".equalsIgnoreCase(effectiveSslMode);
    }

    private static boolean hasCustomSslOverrides(
            String sslFactory, String sslFactoryArg, String sslHostnameVerifier) {
        return isConfigured(sslFactory) || isConfigured(sslFactoryArg) || isConfigured(sslHostnameVerifier);
    }

    private static boolean isConfigured(String value) {
        return value != null && !value.isBlank();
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
