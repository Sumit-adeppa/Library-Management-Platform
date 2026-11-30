package com.example.demo.service;

import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

class LoginRateLimiterTest {

    @Test
    void blocksAfterConfiguredNumberOfFailures() {
        LoginRateLimiter limiter = new LoginRateLimiter(2, 60_000, 100);
        String key = limiter.keyFor("member@example.com", "127.0.0.1");

        assertDoesNotThrow(() -> limiter.assertAllowed(key));
        limiter.recordFailure(key);
        assertDoesNotThrow(() -> limiter.assertAllowed(key));
        limiter.recordFailure(key);

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> limiter.assertAllowed(key));
        assertEquals(429, exception.getStatusCode().value());
    }

    @Test
    void successfulAuthenticationClearsTrackedFailures() {
        LoginRateLimiter limiter = new LoginRateLimiter(2, 60_000, 100);
        String key = limiter.keyFor("member@example.com", "127.0.0.1");

        limiter.recordFailure(key);
        limiter.recordFailure(key);
        assertThrows(ResponseStatusException.class, () -> limiter.assertAllowed(key));

        limiter.recordSuccess(key);

        assertDoesNotThrow(() -> limiter.assertAllowed(key));
    }

    @Test
    void normalizesIdentifierWhenBuildingRateLimitKey() {
        LoginRateLimiter limiter = new LoginRateLimiter(2, 60_000, 100);

        String first = limiter.keyFor(" Member@Example.com ", "127.0.0.1");
        String second = limiter.keyFor("member@example.com", "127.0.0.1");

        assertEquals(first, second);
    }
}
