package com.example.demo.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProductionTransportSecurityValidatorTest {
    @Test
    void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false,
                true, false, ""));
    }

    @Test
    void rejectsProductionWithoutTlsOrRedisProtection() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "production", "http://eureka.internal/eureka/", false, "", false,
                        true, false, ""));
    }

    @Test
    void rejectsProductionWhenNonSecureServicePortRemainsAdvertised() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "production", "https://eureka.internal/eureka/", true,
                        "file:/run/secrets/identity.p12", true, true, true, "redis-secret"));
    }

    @Test
    void acceptsProductionWithSecureServicePortsAndTlsRedis() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true,
                "file:/run/secrets/identity.p12", true, false, true, "redis-secret"));
    }
}
