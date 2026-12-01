package com.example.demo.service;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Exercises the Lua scripts against a real Redis server.
 *
 * Set REDIS_TEST_HOST (and optionally REDIS_TEST_PORT) to enable these tests.
 * GitHub Actions supplies Redis as a job service. Local runs can use
 * docker-compose.redis.yml and set REDIS_TEST_HOST=localhost.
 */
class LoginRateLimiterRedisIntegrationTest {
    private LettuceConnectionFactory connectionFactory;
    private LoginRateLimiter limiter;
    private String keyPrefix;

    @BeforeEach
    void connectToRedis() {
        String host = System.getenv("REDIS_TEST_HOST");
        assumeTrue(host != null && !host.isBlank(),
                "Redis integration tests are enabled when REDIS_TEST_HOST is configured.");

        int port = Integer.parseInt(System.getenv().getOrDefault("REDIS_TEST_PORT", "6379"));
        connectionFactory = new LettuceConnectionFactory(host, port);
        connectionFactory.afterPropertiesSet();
        connectionFactory.start();

        StringRedisTemplate redis = new StringRedisTemplate(connectionFactory);
        redis.afterPropertiesSet();
        keyPrefix = "it:login-limiter:" + UUID.randomUUID();
        limiter = new LoginRateLimiter(redis, 2, 5_000, keyPrefix, 20, 2_000);
    }

    @AfterEach
    void closeRedisConnection() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @Test
    void differentAccountsNeverShareFailureCounters() {
        LoginRateLimiter.Reservation first = limiter.reserveAccount("alice@example.com");
        limiter.complete(first, LoginRateLimiter.Outcome.FAILURE);
        first = limiter.reserveAccount("alice@example.com");
        limiter.complete(first, LoginRateLimiter.Outcome.FAILURE);

        ResponseStatusException blocked = assertThrows(
                ResponseStatusException.class, () -> limiter.reserveAccount("alice@example.com"));
        assertEquals(429, blocked.getStatusCode().value());

        LoginRateLimiter.Reservation second = limiter.reserveAccount("bob@example.com");
        assertNotNull(second);
        limiter.complete(second, LoginRateLimiter.Outcome.ABANDON);
    }

    @Test
    void accountKeysUseDistinctFullDigestsInsteadOfSharedBuckets() {
        LoginRateLimiter.Reservation alice = limiter.reserveAccount("alice@example.com");
        LoginRateLimiter.Reservation bob = limiter.reserveAccount("bob@example.com");

        assertNotEquals(alice.failureKey(), bob.failureKey());
        limiter.complete(alice, LoginRateLimiter.Outcome.ABANDON);
        limiter.complete(bob, LoginRateLimiter.Outcome.ABANDON);
    }

    @Test
    void onlyOneConcurrentAttemptCanBeReservedForAnAccount() throws Exception {
        int workers = 16;
        ExecutorService executor = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<LoginRateLimiter.Reservation>> results = new ArrayList<>();
            for (int i = 0; i < workers; i++) {
                results.add(executor.submit(() -> {
                    start.await();
                    try {
                        return limiter.reserveAccount("concurrent@example.com");
                    } catch (ResponseStatusException exception) {
                        assertEquals(429, exception.getStatusCode().value());
                        return null;
                    }
                }));
            }

            start.countDown();
            List<LoginRateLimiter.Reservation> accepted = new ArrayList<>();
            for (Future<LoginRateLimiter.Reservation> result : results) {
                LoginRateLimiter.Reservation reservation = result.get();
                if (reservation != null) accepted.add(reservation);
            }

            assertEquals(1, accepted.size(),
                    "The atomic Redis reservation must admit only one in-flight attempt per account.");
            limiter.complete(accepted.get(0), LoginRateLimiter.Outcome.ABANDON);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void successfulLoginClearsOnlyItsOwnFailureCounter() {
        LoginRateLimiter.Reservation failed = limiter.reserveAccount("success@example.com");
        limiter.complete(failed, LoginRateLimiter.Outcome.FAILURE);

        LoginRateLimiter.Reservation successful = limiter.reserveAccount("success@example.com");
        limiter.complete(successful, LoginRateLimiter.Outcome.SUCCESS);

        LoginRateLimiter.Reservation next = limiter.reserveAccount("success@example.com");
        assertNotNull(next);
        limiter.complete(next, LoginRateLimiter.Outcome.ABANDON);
    }

    @Test
    void registryCapsDistinctAccountIdentities() {
        StringRedisTemplate redis = redisTemplate();
        LoginRateLimiter smallLimiter = new LoginRateLimiter(
                redis, 2, 5_000, keyPrefix + ":capacity", 2, 2_000);

        LoginRateLimiter.Reservation first = smallLimiter.reserveAccount("capacity-a@example.com");
        LoginRateLimiter.Reservation second = smallLimiter.reserveAccount("capacity-b@example.com");
        smallLimiter.complete(first, LoginRateLimiter.Outcome.ABANDON);
        smallLimiter.complete(second, LoginRateLimiter.Outcome.ABANDON);

        ResponseStatusException full = assertThrows(
                ResponseStatusException.class, () -> smallLimiter.reserveAccount("capacity-c@example.com"));
        assertEquals(503, full.getStatusCode().value());
        assertTrue(full.getReason().contains("capacity"));
    }

    @Test
    void manyUnknownIdentifiersDoNotConsumeCanonicalAccountRegistryCapacity() {
        LoginRateLimiter tinyRegistry = new LoginRateLimiter(
                redisTemplate(), 2, 5_000, keyPrefix + ":unknown-buckets", 1, 2_000);

        for (int index = 0; index < 1_000; index++) {
            try {
                LoginRateLimiter.Reservation reservation =
                        tinyRegistry.reserveUnknownIdentifier("unregistered-" + index + "@example.com");
                tinyRegistry.complete(reservation, LoginRateLimiter.Outcome.FAILURE);
            } catch (ResponseStatusException exception) {
                // Collisions inside the fixed bucket set are deliberately shared.
                assertEquals(429, exception.getStatusCode().value());
            }
        }

        Long trackedCanonicalAccounts = redisTemplate()
                .opsForZSet().zCard(keyPrefix + ":unknown-buckets:tracked-accounts");
        org.junit.jupiter.api.Assertions.assertTrue(
                trackedCanonicalAccounts == null || trackedCanonicalAccounts == 0L);
        var unknownFailureKeys = redisTemplate().keys(keyPrefix + ":unknown-buckets:failure:unknown:bucket:*");
        org.junit.jupiter.api.Assertions.assertTrue(unknownFailureKeys.size() <= 4096);
    }

    @Test
    void failureCounterExpiresAfterItsConfiguredWindow() throws InterruptedException {
        LoginRateLimiter shortWindowLimiter = new LoginRateLimiter(
                redisTemplate(), 1, 300, keyPrefix + ":expiry", 20, 2_000);
        LoginRateLimiter.Reservation failed = shortWindowLimiter.reserveAccount("expiry@example.com");
        shortWindowLimiter.complete(failed, LoginRateLimiter.Outcome.FAILURE);

        Thread.sleep(450);

        LoginRateLimiter.Reservation afterExpiry = shortWindowLimiter.reserveAccount("expiry@example.com");
        assertNotNull(afterExpiry);
        shortWindowLimiter.complete(afterExpiry, LoginRateLimiter.Outcome.ABANDON);
    }

    private StringRedisTemplate redisTemplate() {
        StringRedisTemplate redis = new StringRedisTemplate(connectionFactory);
        redis.afterPropertiesSet();
        return redis;
    }
}
