package com.example.demo.filter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class PublicEndpointRateLimitFilterRedisIntegrationTest {
    private LettuceConnectionFactory connectionFactory;
    private PublicEndpointRateLimitFilter filter;

    @BeforeEach
    void connectToRedis() {
        String host = System.getenv("REDIS_TEST_HOST");
        assumeTrue(host != null && !host.isBlank(),
                "Redis integration tests run when REDIS_TEST_HOST is configured.");

        int port = Integer.parseInt(System.getenv().getOrDefault("REDIS_TEST_PORT", "6379"));
        connectionFactory = new LettuceConnectionFactory(host, port);
        connectionFactory.afterPropertiesSet();
        connectionFactory.start();

        ReactiveStringRedisTemplate redis = new ReactiveStringRedisTemplate(connectionFactory);
        filter = new PublicEndpointRateLimitFilter(
                redis, new TrustedProxyAddressResolver(""), "it:gateway-rate-limit:" + UUID.randomUUID(),
                60_000, 120, 100, 2, 30, 5, 10, 3, 60, 20, 120, 20);
    }

    @AfterEach
    void closeRedisConnection() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @Test
    void enforcesLoginQuotaForTheSameDirectClientAddress() {
        AtomicInteger forwarded = new AtomicInteger();
        ServerWebExchange first = exchange("/api/identity/login", "192.0.2.10");
        ServerWebExchange second = exchange("/api/identity/login", "192.0.2.10");
        ServerWebExchange third = exchange("/api/identity/login", "192.0.2.10");

        var chain = forwardAndCount(forwarded);
        filter.filter(first, chain).block(Duration.ofSeconds(5));
        filter.filter(second, chain).block(Duration.ofSeconds(5));
        filter.filter(third, chain).block(Duration.ofSeconds(5));

        assertEquals(2, forwarded.get());
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, third.getResponse().getStatusCode());
    }

    @Test
    void enforcesAggregateClientQuotaAcrossSensitiveEndpoints() {
        String prefix = "it:gateway-global:" + UUID.randomUUID();
        ReactiveStringRedisTemplate redis = new ReactiveStringRedisTemplate(connectionFactory);
        PublicEndpointRateLimitFilter globalLimiter = new PublicEndpointRateLimitFilter(
                redis, new TrustedProxyAddressResolver(""), prefix,
                60_000, 1, 1, 10, 10, 10, 10, 10, 60, 20, 120, 20);
        AtomicInteger forwarded = new AtomicInteger();

        ServerWebExchange login = exchange("/api/identity/login", "192.0.2.20");
        ServerWebExchange registration = exchange("/api/users/register", "192.0.2.21");

        var chain = forwardAndCount(forwarded);
        globalLimiter.filter(login, chain).block(Duration.ofSeconds(5));
        globalLimiter.filter(registration, chain).block(Duration.ofSeconds(5));

        assertEquals(1, forwarded.get());
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, registration.getResponse().getStatusCode());

        // The aggregate budget is checked before client-specific counters, so
        // unique source addresses cannot allocate extra Redis keys after exhaustion.
        int redisKeys = redis.keys(prefix + ":*").collectList().block().size();
        assertEquals(3, redisKeys, "Only the first accepted request may create counters.");
    }

    @Test
    void enforcesCatalogReadQuotaForTheSameDirectClientAddress() {
        String prefix = "it:catalog-read:" + UUID.randomUUID();
        ReactiveStringRedisTemplate redis = new ReactiveStringRedisTemplate(connectionFactory);
        PublicEndpointRateLimitFilter catalogLimiter = new PublicEndpointRateLimitFilter(
                redis, new TrustedProxyAddressResolver(""), prefix,
                60_000, 120, 100, 10, 30, 5, 10, 3, 2, 20, 120, 20);
        AtomicInteger forwarded = new AtomicInteger();

        ServerWebExchange first = getExchange("/api/books", "192.0.2.30");
        ServerWebExchange second = getExchange("/api/books", "192.0.2.30");
        ServerWebExchange third = getExchange("/api/books", "192.0.2.30");
        var chain = forwardAndCount(forwarded);

        catalogLimiter.filter(first, chain).block(Duration.ofSeconds(5));
        catalogLimiter.filter(second, chain).block(Duration.ofSeconds(5));
        catalogLimiter.filter(third, chain).block(Duration.ofSeconds(5));

        assertEquals(2, forwarded.get());
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, third.getResponse().getStatusCode());
    }

    private ServerWebExchange getExchange(String path, String clientAddress) {
        return MockServerWebExchange.from(MockServerHttpRequest.get(path)
                .remoteAddress(new InetSocketAddress(clientAddress, 12345))
                .build());
    }

    private ServerWebExchange exchange(String path, String clientAddress) {
        return MockServerWebExchange.from(MockServerHttpRequest.post(path)
                .remoteAddress(new InetSocketAddress(clientAddress, 12345))
                .build());
    }

    private org.springframework.cloud.gateway.filter.GatewayFilterChain forwardAndCount(
            AtomicInteger forwarded) {
        return exchange -> {
            forwarded.incrementAndGet();
            return Mono.empty();
        };
    }
}
