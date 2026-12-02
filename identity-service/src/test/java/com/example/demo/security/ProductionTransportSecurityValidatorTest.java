package com.example.demo.security;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ProductionTransportSecurityValidatorTest {
    private static final String DB = "jdbc:postgresql://db.internal:5432/library_identity?sslmode=verify-full";

    private ProductionTransportSecurityValidator validator(
            String eurekaUrl, boolean tls, String keyStore, boolean securePort, boolean nonSecurePort,
            boolean redisTls, String redisPassword, String jdbcUrl, boolean secureCookie,
            String hikariSslMode, String flywayUrl, String flywaySslMode,
            String hikariFactory, String hikariFactoryArg, String hikariHostnameVerifier,
            String flywayFactory, String flywayFactoryArg, String flywayHostnameVerifier) {
        return new ProductionTransportSecurityValidator(
                "production", eurekaUrl, tls, keyStore, securePort, nonSecurePort,
                redisTls, redisPassword, jdbcUrl, secureCookie, hikariSslMode, flywayUrl, flywaySslMode,
                hikariFactory, hikariFactoryArg, hikariHostnameVerifier,
                flywayFactory, flywayFactoryArg, flywayHostnameVerifier);
    }

    @Test void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false,
                true, false, "", "jdbc:postgresql://localhost:5432/library_identity", false,
                "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsProductionWithoutTlsOrRedisProtection() {
        assertThrows(IllegalStateException.class, () -> validator(
                "http://eureka.internal/eureka/", false, "", false, true,
                false, "", DB, true, "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsProductionWhenNonSecureServicePortRemainsAdvertised() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, true,
                true, "redis-secret", DB, true, "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsProductionWithoutVerifiedDatabaseTls() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret",
                "jdbc:postgresql://db.internal:5432/library_identity?sslmode=require",
                true, "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsProductionWithoutSecureRefreshCookie() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, false, "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsContradictoryHikariSslModeOverride() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "disable", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsFlywayUrlWithoutVerifiedPostgresTls() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "",
                "jdbc:postgresql://db.internal:5432/library_identity?sslmode=disable",
                "", "", "", "", "", "", ""));
    }

    @Test void rejectsFlywayDriverPropertyThatDowngradesTls() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "disable", "", "", "", "", "", ""));
    }

    @Test void rejectsCustomHikariSslFactoryAndHostnameVerifier() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "",
                "org.postgresql.ssl.NonValidatingFactory", "", "", "", "", ""));
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "",
                "", "", "com.example.AcceptAllHostnameVerifier", "", "", ""));
    }

    @Test void rejectsCustomFlywaySslFactoryAndHostnameVerifier() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "", "", "", "",
                "org.postgresql.ssl.NonValidatingFactory", "", ""));
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "", "", "", "",
                "", "", "com.example.AcceptAllHostnameVerifier"));
    }

    @Test void rejectsHikariAndFlywaySslFactoryArgumentOverrides() {
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "",
                "", "custom-trust-config", "", "", "", ""));
        assertThrows(IllegalStateException.class, () -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "", "", "", "",
                "", "custom-trust-config", ""));
    }

    @Test void rejectsUrlSslFactoryAndHostnameVerifierParameters() {
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/identity?sslmode=verify-full&sslfactory=org.postgresql.ssl.NonValidatingFactory"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/identity?sslmode=verify-full&sslhostnameverifier=com.example.AcceptAll"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/identity?sslmode=verify-full&sslfactoryarg=custom"));
    }

    @Test void acceptsProductionWithSecureTransportAndRefreshCookie() {
        assertDoesNotThrow(() -> validator(
                "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12", true, false,
                true, "redis-secret", DB, true, "", "", "", "", "", "", "", "", ""));
    }
    @Test void rejectsUnknownEnvironment() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "staging", "http://localhost:8761/eureka/", false, "", false,
                true, false, "", "jdbc:postgresql://localhost:5432/library_identity", false,
                "", "", "", "", "", "", "", "", ""));
    }

}
