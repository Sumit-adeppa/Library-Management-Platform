package com.example.demo.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Refuses production startup when the User Service database or SMTP connection
 * can fall back to unverified or unencrypted transport.
 */
@Component
public class ProductionTransportSecurityValidator {
    public ProductionTransportSecurityValidator(
            @Value("${app.environment:development}") String environment,
            @Value("${eureka.client.service-url.defaultZone}") String eurekaUrl,
            @Value("${server.ssl.enabled:false}") boolean tlsEnabled,
            @Value("${server.ssl.key-store:}") String keyStore,
            @Value("${eureka.instance.secure-port-enabled:false}") boolean secureInstance,
            @Value("${eureka.instance.non-secure-port-enabled:true}") boolean nonSecurePortEnabled,
            @Value("${spring.datasource.url}") String datasourceUrl,
            @Value("${spring.mail.properties.mail.smtp.starttls.enable:false}") boolean smtpStartTlsEnabled,
            @Value("${spring.mail.properties.mail.smtp.starttls.required:false}") boolean smtpStartTlsRequired,
            @Value("${spring.mail.properties.mail.smtp.ssl.checkserveridentity:false}") boolean smtpCheckServerIdentity,
            @Value("${spring.mail.properties.mail.smtp.connectiontimeout:0}") int smtpConnectionTimeout,
            @Value("${spring.mail.properties.mail.smtp.timeout:0}") int smtpReadTimeout,
            @Value("${spring.mail.properties.mail.smtp.writetimeout:0}") int smtpWriteTimeout) {
        if ("production".equalsIgnoreCase(environment)
                && (!isHttps(eurekaUrl) || !tlsEnabled
                || keyStore == null || keyStore.isBlank() || !secureInstance
                || nonSecurePortEnabled
                || !usesPostgresVerifyFull(datasourceUrl)
                || !smtpStartTlsEnabled || !smtpStartTlsRequired || !smtpCheckServerIdentity
                || smtpConnectionTimeout < 1 || smtpReadTimeout < 1 || smtpWriteTimeout < 1)) {
            throw new IllegalStateException(
                    "Production User Service requires HTTPS Eureka, secure-only service TLS, PostgreSQL sslmode=verify-full, and verified SMTP STARTTLS with finite timeouts.");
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
        for (String parameter : jdbcUrl.substring(queryStart + 1).split("&")) {
            String[] pair = parameter.split("=", 2);
            if (pair.length == 2 && "sslmode".equalsIgnoreCase(pair[0])
                    && "verify-full".equalsIgnoreCase(pair[1])) {
                return true;
            }
        }
        return false;
    }

    private boolean isHttps(String value) {
        return value != null && value.regionMatches(true, 0, "https://", 0, 8);
    }
}
