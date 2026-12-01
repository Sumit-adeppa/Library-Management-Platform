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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Supplier;

/**
 * Applies Redis-backed source, endpoint, and aggregate quotas. Forwarded
 * client addresses are resolved only through explicitly trusted proxy CIDRs.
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

    private static final RedisScript<Long> AGGREGATE_BUDGET_SCRIPT = new DefaultRedisScript<>("""
            local current = tonumber(redis.call('GET', KEYS[1]) or '0')
            if current >= tonumber(ARGV[1]) then
                return 0
            end
            local nextCount = redis.call('INCR', KEYS[1])
            if nextCount == 1 then
                redis.call('PEXPIRE', KEYS[1], ARGV[2])
            end
            return 1
            """, Long.class);

    private final ReactiveStringRedisTemplate redis;
    private final TrustedProxyAddressResolver addressResolver;
    private final String keyPrefix;
    private final long windowMillis;
    private final int globalLimit;
    private final int aggregateLimit;
    private final int loginLimit;
    private final int refreshLimit;
    private final int registrationLimit;
    private final int verificationLimit;
    private final int resendLimit;
    private final int catalogReadLimit;
    private final int catalogWriteLimit;
    private final int profileReadLimit;
    private final int logoutLimit;

    public PublicEndpointRateLimitFilter(
            ReactiveStringRedisTemplate redis,
            TrustedProxyAddressResolver addressResolver,
            @Value("${app.edge-rate-limit.key-prefix:library:gateway:edge-limit}") String keyPrefix,
            @Value("${app.edge-rate-limit.window-ms:60000}") long windowMillis,
            @Value("${app.edge-rate-limit.global-per-client-limit:120}") int globalLimit,
            @Value("${app.edge-rate-limit.aggregate-per-minute-limit:10000}") int aggregateLimit,
            @Value("${app.edge-rate-limit.login-per-client-limit:10}") int loginLimit,
            @Value("${app.edge-rate-limit.refresh-per-client-limit:30}") int refreshLimit,
            @Value("${app.edge-rate-limit.registration-per-client-limit:5}") int registrationLimit,
            @Value("${app.edge-rate-limit.verification-per-client-limit:10}") int verificationLimit,
            @Value("${app.edge-rate-limit.resend-per-client-limit:3}") int resendLimit,
            @Value("${app.edge-rate-limit.catalog-read-per-client-limit:60}") int catalogReadLimit,
            @Value("${app.edge-rate-limit.catalog-write-per-client-limit:20}") int catalogWriteLimit,
            @Value("${app.edge-rate-limit.profile-read-per-client-limit:120}") int profileReadLimit,
            @Value("${app.edge-rate-limit.logout-per-client-limit:20}") int logoutLimit) {
        if (keyPrefix == null || keyPrefix.isBlank() || windowMillis < 1
                || globalLimit < 1 || aggregateLimit < 1 || loginLimit < 1
                || refreshLimit < 1 || registrationLimit < 1 || verificationLimit < 1
                || resendLimit < 1 || catalogReadLimit < 1 || catalogWriteLimit < 1
                || profileReadLimit < 1 || logoutLimit < 1) {
            throw new IllegalArgumentException("Edge rate-limit configuration must be positive and non-blank.");
        }
        this.redis = redis;
        this.addressResolver = addressResolver;
        this.keyPrefix = keyPrefix;
        this.windowMillis = windowMillis;
        this.globalLimit = globalLimit;
        this.aggregateLimit = aggregateLimit;
        this.loginLimit = loginLimit;
        this.refreshLimit = refreshLimit;
        this.registrationLimit = registrationLimit;
        this.verificationLimit = verificationLimit;
        this.resendLimit = resendLimit;
        this.catalogReadLimit = catalogReadLimit;
        this.catalogWriteLimit = catalogWriteLimit;
        this.profileReadLimit = profileReadLimit;
        this.logoutLimit = logoutLimit;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        RateLimitPolicy policy = policyFor(
                exchange.getRequest().getMethod() == null ? "" : exchange.getRequest().getMethod().name(),
                exchange.getRequest().getURI().getPath());

        if (policy == null) {
            return chain.filter(exchange);
        }

        // Consume the bounded aggregate budget first. Once this budget is
        // exhausted, no attacker-controlled client address can allocate its
        // own Redis keys.
        return applyAggregateBudget(exchange,
                () -> applyClientRateLimit(exchange, policy, chain));
    }

    private Mono<Void> applyAggregateBudget(
            ServerWebExchange exchange, Supplier<Mono<Void>> next) {
        String aggregateKey = keyPrefix + ":aggregate:all-clients";
        return redis.execute(
                        AGGREGATE_BUDGET_SCRIPT,
                        List.of(aggregateKey),
                        Integer.toString(aggregateLimit),
                        Long.toString(windowMillis))
                .next()
                .defaultIfEmpty(-1L)
                .flatMap(allowed -> allowed == 1L
                        ? next.get()
                        : reject(exchange, HttpStatus.SERVICE_UNAVAILABLE))
                .onErrorResume(DataAccessException.class,
                        exception -> reject(exchange, HttpStatus.SERVICE_UNAVAILABLE));
    }

    private Mono<Void> applyClientRateLimit(
            ServerWebExchange exchange, RateLimitPolicy policy, GatewayFilterChain chain) {
        String clientHash = hashClientAddress(addressResolver.resolve(exchange));
        // This per-client Lua script keys the per-client counters in one Redis slot.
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
        if (path == null) {
            return null;
        }

        if ("GET".equalsIgnoreCase(method)
                && ("/api/books".equals(path) || path.startsWith("/api/books/"))) {
            return new RateLimitPolicy("catalog-read", catalogReadLimit);
        }
        if ("GET".equalsIgnoreCase(method) && "/api/users/me".equals(path)) {
            return new RateLimitPolicy("profile-read", profileReadLimit);
        }

        boolean catalogWriteMethod = "POST".equalsIgnoreCase(method)
                || "PUT".equalsIgnoreCase(method)
                || "PATCH".equalsIgnoreCase(method)
                || "DELETE".equalsIgnoreCase(method);
        if (catalogWriteMethod && ("/api/librarian/books".equals(path)
                || path.startsWith("/api/librarian/books/"))) {
            return new RateLimitPolicy("catalog-write", catalogWriteLimit);
        }

        if (!"POST".equalsIgnoreCase(method)) {
            return null;
        }
        return switch (path) {
            case "/api/identity/login" -> new RateLimitPolicy("login", loginLimit);
            case "/api/identity/logout" -> new RateLimitPolicy("logout", logoutLimit);
            case "/api/identity/refresh" -> new RateLimitPolicy("refresh", refreshLimit);
            case "/api/users/register" -> new RateLimitPolicy("registration", registrationLimit);
            case "/api/users/verify" -> new RateLimitPolicy("verification", verificationLimit);
            case "/api/users/resend-verification" -> new RateLimitPolicy("resend", resendLimit);
            default -> null;
        };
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
        if (status == HttpStatus.TOO_MANY_REQUESTS || status == HttpStatus.SERVICE_UNAVAILABLE) {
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
