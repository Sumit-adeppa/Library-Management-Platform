package com.example.demo.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertFalse;

class ProductionTransportSecurityValidatorTest {
    private static final String DB = "jdbc:postgresql://db.internal:5432/library_identity?sslmode=verify-full";

    @Test
    void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false,
                true, false, "", "jdbc:postgresql://localhost:5432/library_identity", false, "", "", ""));
    }

    @Test
    void rejectsProductionWithoutTlsOrRedisProtection() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "http://eureka.internal/eureka/", false, "", false,
                true, false, "", DB, true, "", "", ""));
    }

    @Test
    void rejectsProductionWhenNonSecureServicePortRemainsAdvertised() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12",
                true, true, true, "redis-secret", DB, true, "", "", ""));
    }

    @Test
    void rejectsProductionWithoutVerifiedDatabaseTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12",
                true, false, true, "redis-secret",
                "jdbc:postgresql://db.internal:5432/library_identity?sslmode=require", true, "", "", ""));
    }

    @Test
    void rejectsProductionWithoutSecureRefreshCookie() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12",
                true, false, true, "redis-secret", DB, false, "", "", ""));
    }

    @Test
    void rejectsDuplicateSslModeParametersEvenWhenFirstModeIsSecure() {
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/identity?sslmode=verify-full&sslmode=disable"));
    }

    @Test
    void rejectsContradictoryHikariSslModeOverride() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12",
                true, false, true, "redis-secret", DB, true, "disable", "", ""));
    }

    @Test
    void rejectsFlywayUrlWithoutVerifiedPostgresTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12",
                true, false, true, "redis-secret", DB, true, "", 
                "jdbc:postgresql://db.internal:5432/library_identity?sslmode=disable", ""));
    }

    @Test
    void rejectsFlywayDriverPropertyThatDowngradesTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12",
                true, false, true, "redis-secret", DB, true, "", "", "disable"));
    }

    @Test
    void acceptsProductionWithSecureTransportAndRefreshCookie() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/identity.p12",
                true, false, true, "redis-secret", DB, true, "", "", ""));
    }
}
