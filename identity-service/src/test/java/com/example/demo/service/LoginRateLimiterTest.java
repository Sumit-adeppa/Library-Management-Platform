package com.example.demo.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class LoginRateLimiterTest {

    @Mock
    private StringRedisTemplate redis;

    @Mock
    private ValueOperations<String, String> values;

    private LoginRateLimiter limiter;

    @BeforeEach
    void setUp() {
        limiter = new LoginRateLimiter(redis, 2, 60_000, "test:login-failures", 128);
    }

    @Test
    void blocksWhenSharedRedisCounterReachesConfiguredLimit() {
        String key = limiter.keyFor("member@example.com", "127.0.0.1");
        when(redis.opsForValue()).thenReturn(values);
        when(values.get(key)).thenReturn("2");

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> limiter.assertAllowed(key));

        assertEquals(429, exception.getStatusCode().value());
    }

    @Test
    void allowsLoginWhenCounterIsBelowLimit() {
        String key = limiter.keyFor("member@example.com", "127.0.0.1");
        when(redis.opsForValue()).thenReturn(values);
        when(values.get(key)).thenReturn("1");

        assertDoesNotThrow(() -> limiter.assertAllowed(key));
    }

    @Test
    void recordsFailureUsingAtomicRedisScript() {
        String key = limiter.keyFor("member@example.com", "127.0.0.1");
        doReturn(1L).when(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));

        limiter.recordFailure(key);

        verify(redis).execute(any(RedisScript.class), anyList(), any(Object[].class));
    }

    @Test
    void successfulAuthenticationDoesNotClearSharedBucketForOtherAccounts() {
        String key = limiter.keyFor("member@example.com", "127.0.0.1");

        limiter.recordSuccess(key);

        verifyNoInteractions(redis);
    }

    @Test
    void normalizesIdentifierBeforeHashing() {
        String first = limiter.keyFor(" Member@Example.com ", "127.0.0.1");
        String second = limiter.keyFor("member@example.com", "127.0.0.1");

        assertEquals(first, second);
    }

    @Test
    void mapsAllIdentifiersIntoConfiguredBoundedBucketSet() {
        for (int i = 0; i < 10_000; i++) {
            String key = limiter.keyFor("member-" + i + "@example.com", "127.0.0.1");
            int bucket = Integer.parseInt(key.substring(key.lastIndexOf(':') + 1));
            org.junit.jupiter.api.Assertions.assertTrue(bucket >= 0 && bucket < 128);
        }
    }

    @Test
    void returnsServiceUnavailableWhenRedisCannotBeReached() {
        String key = limiter.keyFor("member@example.com", "127.0.0.1");
        when(redis.opsForValue()).thenReturn(values);
        when(values.get(key)).thenThrow(new DataAccessResourceFailureException("Redis unavailable"));

        ResponseStatusException exception =
                assertThrows(ResponseStatusException.class, () -> limiter.assertAllowed(key));

        assertEquals(503, exception.getStatusCode().value());
    }
}
