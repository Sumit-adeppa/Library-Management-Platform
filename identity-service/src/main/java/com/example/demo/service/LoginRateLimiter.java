package com.example.demo.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class LoginRateLimiter {
    private static final String OVERFLOW_KEY_PREFIX = "__rate_limit_overflow__:";
    private static final int OVERFLOW_BUCKET_COUNT = 65_536;

    private final Map<String, AttemptWindow> attempts = new ConcurrentHashMap<>();
    private final AttemptWindow[] overflowWindows = new AttemptWindow[OVERFLOW_BUCKET_COUNT];
    private final int maxFailures;
    private final long windowMillis;
    private final int maxTrackedKeys;

    public LoginRateLimiter(
            @Value("${app.login-rate-limit.max-failures:5}") int maxFailures,
            @Value("${app.login-rate-limit.window-ms:900000}") long windowMillis,
            @Value("${app.login-rate-limit.max-tracked-keys:20000}") int maxTrackedKeys) {
        if (maxFailures < 1 || windowMillis < 1 || maxTrackedKeys < 1) {
            throw new IllegalArgumentException("Login rate-limit settings must be positive.");
        }
        this.maxFailures = maxFailures;
        this.windowMillis = windowMillis;
        this.maxTrackedKeys = maxTrackedKeys;
    }

    public synchronized String keyFor(String identifier, String clientAddress) {
        String value = (identifier == null ? "" : identifier.trim().toLowerCase(Locale.ROOT))
                + "|" + (clientAddress == null ? "unknown" : clientAddress);
        String key;
        try {
            key = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable.", exception);
        }

        pruneExpired(System.currentTimeMillis());
        String overflowKey = overflowKeyForHash(key);
        int bucket = overflowBucketIndex(overflowKey);

        // Preserve a still-active overflow window even when a primary-map slot
        // becomes free before that window expires.
        if (attempts.containsKey(key)) {
            return key;
        }
        if (overflowWindows[bucket] != null) {
            return overflowKey;
        }
        if (attempts.size() < maxTrackedKeys) {
            return key;
        }

        // A bounded deterministic overflow table avoids a single global bucket:
        // filling the primary map cannot block unrelated login identifiers.
        return overflowKey;
    }

    public synchronized void assertAllowed(String key) {
        long now = System.currentTimeMillis();
        pruneExpired(now);
        String resolvedKey = resolveKey(key);
        AttemptWindow current = isOverflowKey(resolvedKey)
                ? overflowWindows[overflowBucketIndex(resolvedKey)]
                : attempts.get(resolvedKey);
        if (current != null && current.failures() >= maxFailures) {
            throw limited();
        }
    }

    public synchronized void recordFailure(String key) {
        long now = System.currentTimeMillis();
        pruneExpired(now);
        String resolvedKey = resolveKey(key);
        if (isOverflowKey(resolvedKey)) {
            recordOverflowFailure(overflowBucketIndex(resolvedKey), now);
            return;
        }

        AttemptWindow current = attempts.get(resolvedKey);
        if (current == null || now - current.startedAt() >= windowMillis) {
            if (attempts.size() < maxTrackedKeys) {
                attempts.put(resolvedKey, new AttemptWindow(1, now));
            } else {
                int bucket = overflowBucketIndex(overflowKeyForHash(resolvedKey));
                recordOverflowFailure(bucket, now);
            }
            return;
        }
        attempts.put(resolvedKey, new AttemptWindow(current.failures() + 1, current.startedAt()));
    }

    public synchronized void recordSuccess(String key) {
        String resolvedKey = resolveKey(key);
        // Do not clear a shared overflow bucket on one account's success;
        // another account may hash into the same bounded bucket.
        if (!isOverflowKey(resolvedKey)) {
            attempts.remove(resolvedKey);
        }
    }

    @Scheduled(fixedDelayString = "${app.login-rate-limit.cleanup-delay-ms:60000}")
    public synchronized void cleanup() {
        pruneExpired(System.currentTimeMillis());
    }

    /**
     * A primary key can become untracked between keyFor() and a later operation
     * when concurrent requests fill the map. Resolve it to its same deterministic
     * overflow bucket instead of parsing a normal SHA-256 key as a bucket index.
     */
    private String resolveKey(String key) {
        if (isOverflowKey(key) || attempts.containsKey(key) || attempts.size() < maxTrackedKeys) {
            return key;
        }
        return overflowKeyForHash(key);
    }

    private boolean isOverflowKey(String key) {
        return key != null && key.startsWith(OVERFLOW_KEY_PREFIX);
    }

    private int overflowBucketIndex(String overflowKey) {
        return Integer.parseInt(overflowKey.substring(OVERFLOW_KEY_PREFIX.length()));
    }

    private String overflowKeyForHash(String hash) {
        int bucket = (int) (Long.parseLong(hash.substring(0, 8), 16) % OVERFLOW_BUCKET_COUNT);
        return OVERFLOW_KEY_PREFIX + bucket;
    }

    private void recordOverflowFailure(int bucket, long now) {
        AttemptWindow current = overflowWindows[bucket];
        if (current == null || now - current.startedAt() >= windowMillis) {
            overflowWindows[bucket] = new AttemptWindow(1, now);
        } else {
            overflowWindows[bucket] = new AttemptWindow(current.failures() + 1, current.startedAt());
        }
    }

    private void pruneExpired(long now) {
        attempts.entrySet().removeIf(entry -> now - entry.getValue().startedAt() >= windowMillis);
        for (int i = 0; i < overflowWindows.length; i++) {
            AttemptWindow window = overflowWindows[i];
            if (window != null && now - window.startedAt() >= windowMillis) {
                overflowWindows[i] = null;
            }
        }
    }

    private ResponseStatusException limited() {
        return new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS,
                "Too many login attempts. Try again later.");
    }

    private record AttemptWindow(int failures, long startedAt) {}
}
