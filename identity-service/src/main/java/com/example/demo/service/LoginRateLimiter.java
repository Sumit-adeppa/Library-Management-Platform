package com.example.demo.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Distributed failed-login limiter backed by a bounded set of Redis counters.
 * SHA-256 identifiers are mapped to a fixed number of buckets to prevent
 * attacker-controlled identifiers from creating unbounded Redis keys.
 */
@Component
public class LoginRateLimiter {
    private static final RedisScript<Long> RECORD_FAILURE_SCRIPT = new DefaultRedisScript<>("""
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then
                redis.call('PEXPIRE', KEYS[1], ARGV[1])
            end
            return count
            """, Long.class);

    private final StringRedisTemplate redis;
    private final int maxFailures;
    private final long windowMillis;
    private final String keyPrefix;
    private final int bucketCount;

    public LoginRateLimiter(
            StringRedisTemplate redis,
            @Value("${app.login-rate-limit.max-failures:5}") int maxFailures,
            @Value("${app.login-rate-limit.window-ms:900000}") long windowMillis,
            @Value("${app.login-rate-limit.key-prefix:library:identity:login-failures}") String keyPrefix,
            @Value("${app.login-rate-limit.bucket-count:65536}") int bucketCount) {
        if (maxFailures < 1 || windowMillis < 1 || keyPrefix == null || keyPrefix.isBlank()
                || bucketCount < 1) {
            throw new IllegalArgumentException("Login rate-limit settings must be valid and positive.");
        }
        this.redis = redis;
        this.maxFailures = maxFailures;
        this.windowMillis = windowMillis;
        this.keyPrefix = keyPrefix;
        this.bucketCount = bucketCount;
    }

    public String keyFor(String identifier, String clientAddress) {
        String value = (identifier == null ? "" : identifier.trim().toLowerCase(Locale.ROOT))
                + "|" + (clientAddress == null ? "unknown" : clientAddress);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            long hashPrefix = Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(digest).getInt());
            int bucket = (int) (hashPrefix % bucketCount);
            return keyPrefix + ":" + bucket;
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable.", exception);
        }
    }

    public void assertAllowed(String key) {
        try {
            String value = redis.opsForValue().get(key);
            if (value != null && Long.parseLong(value) >= maxFailures) {
                throw tooManyAttempts();
            }
        } catch (DataAccessException exception) {
            throw redisUnavailable(exception);
        } catch (NumberFormatException exception) {
            throw redisUnavailable(exception);
        }
    }

    public void recordFailure(String key) {
        try {
            redis.execute(RECORD_FAILURE_SCRIPT, List.of(key), Long.toString(windowMillis));
        } catch (DataAccessException exception) {
            throw redisUnavailable(exception);
        }
    }

    /**
     * Counters are shared by a bounded bucket of identifiers. Deleting a
     * bucket after one successful login could erase failures recorded for
     * another identifier mapped to the same bucket. Let the fixed-window TTL
     * expire the counter instead.
     */
    public void recordSuccess(String key) {
        // Intentionally left empty.
    }

    private ResponseStatusException tooManyAttempts() {
        return new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS,
                "Too many login attempts. Try again later.");
    }

    private ResponseStatusException redisUnavailable(Exception cause) {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                "Login protection is temporarily unavailable. Please try again later.", cause);
    }
}
