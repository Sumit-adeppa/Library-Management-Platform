package com.example.demo.filter;

import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;

import static org.junit.jupiter.api.Assertions.assertEquals;

class GatewayBackendAuthenticationFilterTest {

    @Test
    void replacesClientSuppliedGatewayHeaderWithGatewaySecret() {
        GatewayBackendAuthenticationFilter filter =
                new GatewayBackendAuthenticationFilter("a-very-long-test-gateway-key-123456789");

        var exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/users/register")
                        .header(GatewayBackendAuthenticationFilter.HEADER_NAME, "attacker-value")
                        .build());

        filter.filter(exchange, forwarded -> {
            assertEquals("a-very-long-test-gateway-key-123456789",
                    forwarded.getRequest().getHeaders()
                            .getFirst(GatewayBackendAuthenticationFilter.HEADER_NAME));
            return Mono.empty();
        }).block();
    }

    @Test
    void injectsGatewayHeaderForIdentityAndJwksRoutes() {
        GatewayBackendAuthenticationFilter filter =
                new GatewayBackendAuthenticationFilter("a-very-long-test-gateway-key-123456789");

        for (String path : new String[]{"/api/identity/login", "/.well-known/jwks.json"}) {
            var exchange = MockServerWebExchange.from(MockServerHttpRequest.get(path).build());
            filter.filter(exchange, forwarded -> {
                assertEquals("a-very-long-test-gateway-key-123456789",
                        forwarded.getRequest().getHeaders()
                                .getFirst(GatewayBackendAuthenticationFilter.HEADER_NAME));
                return Mono.empty();
            }).block();
        }
    }

    @Test
    void rejectsPlaceholderOrShortGatewaySecretsAtStartup() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> new GatewayBackendAuthenticationFilter("CHANGE_ME"));
    }
}
