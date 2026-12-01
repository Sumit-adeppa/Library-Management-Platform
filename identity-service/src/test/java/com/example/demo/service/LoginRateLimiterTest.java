package com.example.demo.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class LoginRateLimiterTest {

    @Mock
    private StringRedisTemplate redis;

    private LoginRateLimiter limiter;

    @BeforeEach
    void setUp() {
        limiter = new LoginRateLimiter(redis, 5, 900_000,
                "test:login-failures", 20_000, 120_000);
    }

    @Test
    void usesIndependentFullDigestKeysForDifferentAccounts() {
        doReturn(1L).when(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));

        LoginRateLimiter.Reservation alice = limiter.reserveAccount("Alice@example.com");
        LoginRateLimiter.Reservation bob = limiter.reserveAccount("bob@example.com");

        assertNotEquals(alice.failureKey(), bob.failureKey());
        assertNotEquals(alice.reservationKey(), bob.reservationKey());
    }

    @Test
    void rejectsAccountAtConfiguredFailureThreshold() {
        doReturn(0L).when(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> limiter.reserveAccount("member@example.com"));

        assertEquals(429, exception.getStatusCode().value());
    }

    @Test
    void rejectsWhenSameAccountAlreadyHasAnInflightAttempt() {
        doReturn(-1L).when(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> limiter.reserveAccount("member@example.com"));

        assertEquals(429, exception.getStatusCode().value());
        assertTrue(exception.getReason().contains("already being processed"));
    }

    @Test
    void failsClosedWhenDistinctAccountRegistryIsFull() {
        doReturn(-2L).when(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> limiter.reserveAccount("new@example.com"));

        assertEquals(503, exception.getStatusCode().value());
    }

    @Test
    void completesReservationsWithOutcomeUsingAtomicRedisScript() {
        doReturn(1L).when(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));
        LoginRateLimiter.Reservation reservation = limiter.reserveAccount("member@example.com");

        limiter.complete(reservation, LoginRateLimiter.Outcome.FAILURE);

        verify(redis, org.mockito.Mockito.times(2))
                .execute(any(RedisScript.class), anyList(), any(Object[].class));
    }

    @Test
    void rejectsAReservationThatExpiredBeforeFinalization() {
        doReturn(1L, 0L).when(redis)
                .execute(any(RedisScript.class), anyList(), any(Object[].class));
        LoginRateLimiter.Reservation reservation = limiter.reserveAccount("member@example.com");

        ResponseStatusException exception = assertThrows(ResponseStatusException.class,
                () -> limiter.complete(reservation, LoginRateLimiter.Outcome.SUCCESS));

        assertEquals(503, exception.getStatusCode().value());
    }

    @Test
    void returnsServiceUnavailableWhenRedisIsUnavailable() {
        doThrow(new DataAccessResourceFailureException("Redis unavailable"))
                .when(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> limiter.reserveAccount("member@example.com"));

        assertEquals(503, exception.getStatusCode().value());
    }
}
