package com.example.demo.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProductionTransportSecurityValidatorTest {
    @Test
    void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false));
    }

    @Test
    void rejectsProductionWithoutHttpsEurekaAndSecureInstance() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "production", "http://eureka.internal/eureka/", false, "", false));
    }

    @Test
    void acceptsProductionHttpsConfiguration() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true,
                "file:/run/secrets/identity.p12", true));
    }
}
