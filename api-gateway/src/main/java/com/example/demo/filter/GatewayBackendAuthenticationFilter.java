package com.example.demo.filter;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Replaces any client-supplied gateway credential with the secret held by the
 * Gateway. Downstream services reject routed API requests without this header.
 */
@Component
public class GatewayBackendAuthenticationFilter implements GlobalFilter, Ordered {
    public static final String HEADER_NAME = "X-Gateway-Internal-Key";

    private final String gatewayKey;

    public GatewayBackendAuthenticationFilter(
            @Value("${app.security.gateway-api-key}") String gatewayKey) {
        if (gatewayKey == null || gatewayKey.length() < 32
                || gatewayKey.startsWith("replace_with_")
                || "CHANGE_ME".equals(gatewayKey)) {
            throw new IllegalStateException(
                    "GATEWAY_INTERNAL_API_KEY must be a non-placeholder secret of at least 32 characters.");
        }
        this.gatewayKey = gatewayKey;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();
        if (!isBackendPath(path)) {
            return chain.filter(exchange);
        }

        ServerWebExchange authenticated = exchange.mutate()
                .request(request -> request.headers(headers -> {
                    headers.remove(HEADER_NAME);
                    headers.set(HEADER_NAME, gatewayKey);
                }))
                .build();
        return chain.filter(authenticated);
    }

    static boolean isBackendPath(String path) {
        return path != null && (path.startsWith("/api/")
                || "/.well-known/jwks.json".equals(path));
    }

    @Override
    public int getOrder() {
        return -100;
    }
}
