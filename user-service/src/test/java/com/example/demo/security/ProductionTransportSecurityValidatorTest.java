package com.example.demo.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProductionTransportSecurityValidatorTest {
    @Test
    void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false, true));
    }

    @Test
    void rejectsProductionWithoutHttpsAndSecureOnlyServicePort() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "production", "http://eureka.internal/eureka/", false, "", false, true));
    }

    @Test
    void rejectsProductionWhenNonSecureServicePortRemainsAdvertised() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "production", "https://eureka.internal/eureka/", true,
                        "file:/run/secrets/user.p12", true, true));
    }

    @Test
    void acceptsProductionHttpsAndSecureOnlyServicePort() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true,
                "file:/run/secrets/user.p12", true, false));
    }
}
