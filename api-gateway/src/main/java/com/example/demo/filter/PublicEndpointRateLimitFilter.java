package com.example.demo.filter;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

/**
 * Applies an atomic, Redis-backed source-address quota to public
 * authentication and account-verification endpoints.
 *
 * Only the direct transport peer address is used. Forwarded headers are
 * deliberately ignored because they are untrusted unless a deployment has
 * explicitly established and enforced a trusted-proxy boundary.
 */
@Component
public class PublicEndpointRateLimitFilter implements GlobalFilter, Ordered {
    private static final RedisScript<Long> RATE_LIMIT_SCRIPT = new DefaultRedisScript<>("""
            local globalCount = tonumber(redis.call('GET', KEYS[1]) or '0')
            local endpointCount = tonumber(redis.call('GET', KEYS[2]) or '0')

            if globalCount >= tonumber(ARGV[1]) or endpointCount >= tonumber(ARGV[2]) then
                return 0
            end

            local nextGlobal = redis.call('INCR', KEYS[1])
            if nextGlobal == 1 then
                redis.call('PEXPIRE', KEYS[1], ARGV[3])
            end

            local nextEndpoint = redis.call('INCR', KEYS[2])
            if nextEndpoint == 1 then
                redis.call('PEXPIRE', KEYS[2], ARGV[3])
            end

            return 1
            """, Long.class);

    private final ReactiveStringRedisTemplate redis;
    private final String keyPrefix;
    private final long windowMillis;
    private final int globalLimit;
    private final int loginLimit;
    private final int refreshLimit;
    private final int registrationLimit;
    private final int verificationLimit;
    private final int resendLimit;

    public PublicEndpointRateLimitFilter(
            ReactiveStringRedisTemplate redis,
            @Value("${app.edge-rate-limit.key-prefix:library:gateway:edge-limit}") String keyPrefix,
            @Value("${app.edge-rate-limit.window-ms:60000}") long windowMillis,
            @Value("${app.edge-rate-limit.global-per-client-limit:120}") int globalLimit,
            @Value("${app.edge-rate-limit.login-per-client-limit:10}") int loginLimit,
            @Value("${app.edge-rate-limit.refresh-per-client-limit:30}") int refreshLimit,
            @Value("${app.edge-rate-limit.registration-per-client-limit:5}") int registrationLimit,
            @Value("${app.edge-rate-limit.verification-per-client-limit:10}") int verificationLimit,
            @Value("${app.edge-rate-limit.resend-per-client-limit:3}") int resendLimit) {
        if (keyPrefix == null || keyPrefix.isBlank() || windowMillis < 1
                || globalLimit < 1 || loginLimit < 1 || refreshLimit < 1
                || registrationLimit < 1 || verificationLimit < 1 || resendLimit < 1) {
            throw new IllegalArgumentException("Edge rate-limit configuration must be positive and non-blank.");
        }
        this.redis = redis;
        this.keyPrefix = keyPrefix;
        this.windowMillis = windowMillis;
        this.globalLimit = globalLimit;
        this.loginLimit = loginLimit;
        this.refreshLimit = refreshLimit;
        this.registrationLimit = registrationLimit;
        this.verificationLimit = verificationLimit;
        this.resendLimit = resendLimit;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        RateLimitPolicy policy = policyFor(
                exchange.getRequest().getMethod() == null ? "" : exchange.getRequest().getMethod().name(),
                exchange.getRequest().getURI().getPath());

        if (policy == null) {
            return chain.filter(exchange);
        }

        String clientHash = hashClientAddress(directClientAddress(exchange));
        // The hash tag keeps both keys in the same Redis Cluster slot.
        String hashTag = "{" + clientHash + "}";
        List<String> keys = List.of(
                keyPrefix + ":" + hashTag + ":global",
                keyPrefix + ":" + hashTag + ":" + policy.bucket());

        return redis.execute(
                        RATE_LIMIT_SCRIPT,
                        keys,
                        Integer.toString(globalLimit),
                        Integer.toString(policy.limit()),
                        Long.toString(windowMillis))
                .next()
                .defaultIfEmpty(-1L)
                .flatMap(allowed -> allowed == 1L
                        ? chain.filter(exchange)
                        : reject(exchange, allowed == 0L
                                ? HttpStatus.TOO_MANY_REQUESTS
                                : HttpStatus.SERVICE_UNAVAILABLE))
                .onErrorResume(DataAccessException.class,
                        exception -> reject(exchange, HttpStatus.SERVICE_UNAVAILABLE));
    }

    RateLimitPolicy policyFor(String method, String path) {
        if (!"POST".equalsIgnoreCase(method) || path == null) {
            return null;
        }
        return switch (path) {
            case "/api/identity/login" -> new RateLimitPolicy("login", loginLimit);
            case "/api/identity/refresh" -> new RateLimitPolicy("refresh", refreshLimit);
            case "/api/users/register" -> new RateLimitPolicy("registration", registrationLimit);
            case "/api/users/verify" -> new RateLimitPolicy("verification", verificationLimit);
            case "/api/users/resend-verification" -> new RateLimitPolicy("resend", resendLimit);
            default -> null;
        };
    }

    private String directClientAddress(ServerWebExchange exchange) {
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        if (remote == null) {
            return "unknown";
        }
        return remote.getAddress() == null
                ? remote.getHostString()
                : remote.getAddress().getHostAddress();
    }

    private String hashClientAddress(String address) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(address.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable.", exception);
        }
    }

    private Mono<Void> reject(ServerWebExchange exchange, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        if (status == HttpStatus.TOO_MANY_REQUESTS) {
            long retryAfterSeconds = Math.max(1, (windowMillis + 999) / 1000);
            exchange.getResponse().getHeaders().set(
                    HttpHeaders.RETRY_AFTER, Long.toString(retryAfterSeconds));
        }
        return exchange.getResponse().setComplete();
    }

    @Override
    public int getOrder() {
        return -10;
    }

    record RateLimitPolicy(String bucket, int limit) {
    }
}
