package com.example.demo.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * Per-account distributed login limiter.
 *
 * Account counters use the full SHA-256 digest so unrelated accounts never
 * share a failure counter. A bounded Redis sorted set caps the number of
 * distinct account identities tracked during the retention window.
 */
@Component
public class LoginRateLimiter {
    private static final long ACCOUNT_TRACKING_MULTIPLIER = 2L;
    private static final int UNKNOWN_IDENTIFIER_BUCKETS = 4096;

    private static final RedisScript<Long> RESERVE_UNKNOWN_SCRIPT = new DefaultRedisScript<>("""
            local failures = redis.call('GET', KEYS[1])
            if failures and tonumber(failures) >= tonumber(ARGV[1]) then
                return 0
            end
            local acquired = redis.call('SET', KEYS[2], ARGV[2], 'NX', 'PX', ARGV[3])
            if not acquired then
                return -1
            end
            return 1
            """, Long.class);

    private static final RedisScript<Long> RESERVE_SCRIPT = new DefaultRedisScript<>("""
            local failures = redis.call('GET', KEYS[1])
            if failures and tonumber(failures) >= tonumber(ARGV[1]) then
                return 0
            end

            local clock = redis.call('TIME')
            local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
            redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)

            local tracked = redis.call('ZSCORE', KEYS[3], ARGV[4])
            if not tracked and redis.call('ZCARD', KEYS[3]) >= tonumber(ARGV[2]) then
                return -2
            end

            -- Refresh the tracked-account lease on every request. This keeps
            -- the registry entry alive at least as long as the account's
            -- latest failure counter can remain in Redis.
            redis.call('ZADD', KEYS[3], now + tonumber(ARGV[3]), ARGV[4])
            redis.call('PEXPIRE', KEYS[3], ARGV[3])

            local acquired = redis.call('SET', KEYS[2], ARGV[5], 'NX', 'PX', ARGV[6])
            if not acquired then
                return -1
            end
            return 1
            """, Long.class);

    private static final RedisScript<Long> COMPLETE_SCRIPT = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[2]) ~= ARGV[1] then
                return 0
            end

            if ARGV[2] == 'FAILURE' then
                local count = redis.call('INCR', KEYS[1])
                if count == 1 then
                    redis.call('PEXPIRE', KEYS[1], ARGV[3])
                end
            elseif ARGV[2] == 'SUCCESS' then
                redis.call('DEL', KEYS[1])
            end

            redis.call('DEL', KEYS[2])
            return 1
            """, Long.class);

    private final StringRedisTemplate redis;
    private final int maxFailures;
    private final long windowMillis;
    private final String keyPrefix;
    private final int maxTrackedAccounts;
    private final long reservationTtlMillis;

    public LoginRateLimiter(
            StringRedisTemplate redis,
            @Value("${app.login-rate-limit.max-failures:5}") int maxFailures,
            @Value("${app.login-rate-limit.window-ms:900000}") long windowMillis,
            @Value("${app.login-rate-limit.key-prefix:library:identity:login-failures}") String keyPrefix,
            @Value("${app.login-rate-limit.max-tracked-accounts:20000}") int maxTrackedAccounts,
            @Value("${app.login-rate-limit.reservation-ttl-ms:120000}") long reservationTtlMillis) {
        if (maxFailures < 1 || windowMillis < 1 || keyPrefix == null || keyPrefix.isBlank()
                || maxTrackedAccounts < 1 || reservationTtlMillis < 1
                || windowMillis > Long.MAX_VALUE / ACCOUNT_TRACKING_MULTIPLIER) {
            throw new IllegalArgumentException("Login rate-limit settings must be valid and positive.");
        }
        this.redis = redis;
        this.maxFailures = maxFailures;
        this.windowMillis = windowMillis;
        this.keyPrefix = keyPrefix;
        this.maxTrackedAccounts = maxTrackedAccounts;
        this.reservationTtlMillis = reservationTtlMillis;
    }

    public Reservation reserveAccount(String canonicalAccountId) {
        return reserveScoped("account", canonicalAccountId);
    }

    /**
     * Unknown identifiers never allocate one Redis key per supplied value.
     * They share a fixed set of expiring buckets that is separate from
     * canonical accounts and therefore cannot fill the tracked-account set.
     */
    public Reservation reserveUnknownIdentifier(String identifier) {
        if (identifier == null || identifier.isBlank()) {
            throw new IllegalArgumentException("A non-blank login identity is required.");
        }
        String normalizedHash = hashIdentifier("unknown:" + identifier.trim().toLowerCase(Locale.ROOT));
        long hashPrefix = Long.parseUnsignedLong(normalizedHash.substring(0, 8), 16);
        int bucket = (int) (hashPrefix % UNKNOWN_IDENTIFIER_BUCKETS);
        String suffix = ":unknown:bucket:" + bucket;
        String failureKey = keyPrefix + ":failure" + suffix;
        String reservationKey = keyPrefix + ":inflight" + suffix;
        String token = UUID.randomUUID().toString();

        try {
            Long result = redis.execute(
                    RESERVE_UNKNOWN_SCRIPT,
                    List.of(failureKey, reservationKey),
                    Integer.toString(maxFailures),
                    token,
                    Long.toString(reservationTtlMillis));
            return reservationFromResult(result, failureKey, reservationKey, token);
        } catch (DataAccessException exception) {
            throw redisUnavailable(exception);
        }
    }

    private Reservation reserveScoped(String namespace, String identifier) {
        if (identifier == null || identifier.isBlank()) {
            throw new IllegalArgumentException("A non-blank login identity is required.");
        }
        String scopedIdentity = namespace + ":" + identifier.trim().toLowerCase(Locale.ROOT);
        String accountHash = hashIdentifier(scopedIdentity);
        String failureKey = keyPrefix + ":failure:" + accountHash;
        String reservationKey = keyPrefix + ":inflight:" + accountHash;
        String trackedAccountsKey = keyPrefix + ":tracked-accounts";
        String token = UUID.randomUUID().toString();

        try {
            Long result = redis.execute(
                    RESERVE_SCRIPT,
                    List.of(failureKey, reservationKey, trackedAccountsKey),
                    Integer.toString(maxFailures),
                    Integer.toString(maxTrackedAccounts),
                    Long.toString(windowMillis * ACCOUNT_TRACKING_MULTIPLIER),
                    accountHash,
                    token,
                    Long.toString(reservationTtlMillis));

            return reservationFromResult(result, failureKey, reservationKey, token);
        } catch (DataAccessException exception) {
            throw redisUnavailable(exception);
        }
    }

    private Reservation reservationFromResult(Long result, String failureKey,
            String reservationKey, String token) {
        if (result == null) {
            throw redisUnavailable(null);
        }
        if (result == 0L) {
            throw tooManyAttempts();
        }
        if (result == -1L) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS,
                    "A login attempt for this account is already being processed.");
        }
        if (result == -2L) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Login rate limiter is at capacity. Please retry later.");
        }
        if (result != 1L) {
            throw redisUnavailable(null);
        }
        return new Reservation(failureKey, reservationKey, token);
    }

    public void complete(Reservation reservation, Outcome outcome) {
        if (reservation == null || outcome == null) {
            throw new IllegalArgumentException("A login reservation and outcome are required.");
        }

        try {
            Long result = redis.execute(
                    COMPLETE_SCRIPT,
                    List.of(reservation.failureKey(), reservation.reservationKey()),
                    reservation.token(),
                    outcome.name(),
                    Long.toString(windowMillis));

            if (result == null || result != 1L) {
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                        "Login attempt reservation expired. Please retry authentication.");
            }
        } catch (DataAccessException exception) {
            throw redisUnavailable(exception);
        }
    }

    private String hashIdentifier(String identifier) {
        String normalized = identifier == null ? "" : identifier.trim().toLowerCase(Locale.ROOT);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(normalized.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(ByteBuffer.wrap(digest).array());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable.", exception);
        }
    }

    private ResponseStatusException tooManyAttempts() {
        return new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS,
                "Too many login attempts. Try again later.");
    }

    private ResponseStatusException redisUnavailable(Exception cause) {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                "Login protection is temporarily unavailable. Please try again later.", cause);
    }

    public record Reservation(String failureKey, String reservationKey, String token) {}

    public enum Outcome {
        FAILURE,
        SUCCESS,
        ABANDON
    }
}
