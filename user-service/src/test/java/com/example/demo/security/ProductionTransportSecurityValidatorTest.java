package com.example.demo.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProductionTransportSecurityValidatorTest {
    private static final String HTTPS_EUREKA = "https://eureka.internal/eureka/";
    private static final String DATABASE = "jdbc:postgresql://db.internal:5432/library_users?sslmode=verify-full";
    private static final String KEYSTORE = "file:/run/secrets/user.p12";

    @Test
    void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false, true,
                "jdbc:postgresql://localhost:5432/library_users", false, false, false, 0, 0, 0, "", "", ""));
    }

    @Test
    void rejectsProductionWithoutPostgresCertificateVerification() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", HTTPS_EUREKA, true, KEYSTORE, true, false,
                "jdbc:postgresql://db.internal:5432/library_users?sslmode=require",
                true, true, true, 5000, 10000, 10000, "", "", ""));
    }

    @Test
    void rejectsProductionWithoutVerifiedSmtpStartTlsAndTimeouts() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", HTTPS_EUREKA, true, KEYSTORE, true, false,
                DATABASE, true, false, false, 0, 0, 0, "", "", ""));
    }

    @Test
    void rejectsContradictoryHikariSslModeOverride() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", HTTPS_EUREKA, true, KEYSTORE, true, false,
                DATABASE, true, true, true, 5000, 10000, 10000, "disable", "", ""));
    }

    @Test
    void rejectsFlywayUrlWithoutVerifiedPostgresTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", HTTPS_EUREKA, true, KEYSTORE, true, false,
                DATABASE, true, true, true, 5000, 10000, 10000, "",
                "jdbc:postgresql://db.internal:5432/library_users?sslmode=disable", "", ""));
    }

    @Test
    void rejectsFlywayDriverPropertyThatDowngradesTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", HTTPS_EUREKA, true, KEYSTORE, true, false,
                DATABASE, true, true, true, 5000, 10000, 10000, "", "", "disable"));
    }

    @Test
    void acceptsProductionOnlyWithVerifiedDatabaseAndSmtpTransport() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "production", HTTPS_EUREKA, true, KEYSTORE, true, false,
                DATABASE, true, true, true, 5000, 10000, 10000, "", "", ""));
    }

    @Test
    void recognizesOnlyVerifyFullPostgresUrls() {
        assertTrue(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&connectTimeout=3"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=require"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&sslmode=disable"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?%73slmode=verify-full&sslmode=disable"));
    }
}
