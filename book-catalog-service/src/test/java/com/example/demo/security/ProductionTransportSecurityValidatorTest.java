package com.example.demo.security;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProductionTransportSecurityValidatorTest {
    @Test void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false, true,
                "jdbc:postgresql://localhost:5432/library_catalog", "", "", ""));
    }
    @Test void rejectsProductionWithoutVerifiedDatabaseTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/catalog.p12",
                true, false, "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=require", "", "", ""));
    }
    @Test void rejectsDuplicateSslModeParameters() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/catalog.p12",
                true, false, "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=verify-full&sslmode=disable", "", "", ""));
    }
    @Test void rejectsContradictoryHikariSslModeOverride() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/catalog.p12",
                true, false, "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=verify-full", "disable", "", ""));
    }
    @Test void rejectsFlywayUrlWithoutVerifiedPostgresTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/catalog.p12",
                true, false, "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=verify-full", "",
                "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=disable", ""));
    }
    @Test void rejectsFlywayDriverPropertyThatDowngradesTls() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/catalog.p12",
                true, false, "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=verify-full", "", "", "disable"));
    }
    @Test void acceptsProductionWithVerifiedDatabaseTls() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "file:/run/secrets/catalog.p12",
                true, false, "jdbc:postgresql://db.internal:5432/library_catalog?sslmode=verify-full", "", "", ""));
    }
}
