package com.example.demo.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProductionTransportSecurityValidatorTest {
    @Test
    void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, ""));
    }

    @Test
    void rejectsProductionWithPlainHttpEureka() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "production", "http://eureka.internal/eureka/", true, "redis-secret"));
    }

    @Test
    void rejectsProductionWithoutRedisTlsOrAuthentication() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "production", "https://eureka.internal/eureka/", false, ""));
    }

    @Test
    void acceptsProductionHttpsEurekaAndAuthenticatedTlsRedis() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "production", "https://eureka.internal/eureka/", true, "redis-secret"));
    }
    @Test
    void rejectsUnknownEnvironment() {
        assertThrows(IllegalStateException.class, () ->
                new ProductionTransportSecurityValidator(
                        "staging", "http://localhost:8761/eureka/", false, ""));
    }

}
