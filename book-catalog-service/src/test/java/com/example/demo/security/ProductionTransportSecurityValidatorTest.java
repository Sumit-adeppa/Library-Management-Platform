package com.example.demo.security;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ProductionTransportSecurityValidatorTest {
    private static final String DB = "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=verify-full";

    private ProductionTransportSecurityValidator validator(
            String jdbcUrl, String hikariSslMode, String flywayUrl, String flywaySslMode,
            String hikariFactory, String hikariFactoryArg, String hikariHostnameVerifier,
            String flywayFactory, String flywayFactoryArg, String flywayHostnameVerifier) {
        return new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true,
                "file:/run/secrets/catalog.p12", true, false, jdbcUrl,
                hikariSslMode, flywayUrl, flywaySslMode,
                hikariFactory, hikariFactoryArg, hikariHostnameVerifier,
                flywayFactory, flywayFactoryArg, flywayHostnameVerifier);
    }

    @Test void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false, true,
                "jdbc:postgresql://localhost:5432/library_catalog", "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsProductionWithoutVerifiedDatabaseTls() {
        assertThrows(IllegalStateException.class, () -> validator(
                "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=require",
                "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsDuplicateSslModeParameters() {
        assertThrows(IllegalStateException.class, () -> validator(
                "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=verify-full&sslmode=disable",
                "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsContradictoryHikariSslModeOverride() {
        assertThrows(IllegalStateException.class, () -> validator(DB, "disable", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsFlywayUrlWithoutVerifiedPostgresTls() {
        assertThrows(IllegalStateException.class, () -> validator(
                DB, "", "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=disable",
                "", "", "", "", "", "", ""));
    }

    @Test void rejectsFlywayDriverPropertyThatDowngradesTls() {
        assertThrows(IllegalStateException.class, () -> validator(DB, "", "", "disable", "", "", "", "", "", ""));
    }

    @Test void rejectsCustomHikariFactoryOrHostnameVerifier() {
        assertThrows(IllegalStateException.class, () -> validator(DB, "", "", "",
                "org.postgresql.ssl.NonValidatingFactory", "", "", "", "", ""));
        assertThrows(IllegalStateException.class, () -> validator(DB, "", "", "",
                "", "", "com.example.AcceptAllHostnameVerifier", "", "", ""));
    }

    @Test void rejectsCustomFlywayFactoryOrHostnameVerifier() {
        assertThrows(IllegalStateException.class, () -> validator(DB, "", "", "",
                "", "", "", "org.postgresql.ssl.NonValidatingFactory", "", ""));
        assertThrows(IllegalStateException.class, () -> validator(DB, "", "", "",
                "", "", "", "", "", "com.example.AcceptAllHostnameVerifier"));
    }

    @Test void rejectsUrlSslFactoryAndHostnameVerifierParameters() {
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/catalog?sslmode=verify-full&sslfactory=org.postgresql.ssl.NonValidatingFactory"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/catalog?sslmode=verify-full&sslhostnameverifier=com.example.AcceptAll"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/catalog?sslmode=verify-full&sslfactoryarg=custom"));
    }

    @Test void rejectsHikariAndFlywaySslFactoryArgumentOverrides() {
        assertThrows(IllegalStateException.class, () -> validator(DB, "", "", "",
                "", "custom-trust-config", "", "", "", ""));
        assertThrows(IllegalStateException.class, () -> validator(DB, "", "", "",
                "", "", "", "", "custom-trust-config", ""));
    }

    @Test void acceptsProductionWithVerifiedDatabaseTls() {
        assertDoesNotThrow(() -> validator(DB, "", "", "", "", "", "", "", "", ""));
    }
    @Test void rejectsUnknownEnvironment() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "staging", "http://localhost:8761/eureka/", false, "", false, true,
                "jdbc:postgresql://localhost:5432/library_catalog", "", "", "", "", "", "", "", "", ""));
    }

}
