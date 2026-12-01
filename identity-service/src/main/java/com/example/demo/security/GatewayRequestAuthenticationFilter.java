package com.example.demo.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Requires requests to public identity and JWKS endpoints to originate from
 * the API Gateway. Network isolation remains required as defense in depth.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class GatewayRequestAuthenticationFilter extends OncePerRequestFilter {
    private static final String HEADER_NAME = "X-Gateway-Internal-Key";

    private final byte[] expectedKey;

    public GatewayRequestAuthenticationFilter(
            @Value("${app.security.gateway-api-key}") String gatewayKey) {
        if (gatewayKey == null || gatewayKey.length() < 32
                || gatewayKey.startsWith("replace_with_")
                || "CHANGE_ME".equals(gatewayKey)) {
            throw new IllegalStateException(
                    "GATEWAY_INTERNAL_API_KEY must be a non-placeholder secret of at least 32 characters.");
        }
        this.expectedKey = gatewayKey.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return !(path.startsWith("/api/identity/")
                || "/.well-known/jwks.json".equals(path)
                || "/actuator/health".equals(path));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String supplied = request.getHeader(HEADER_NAME);
        if (supplied == null || !MessageDigest.isEqual(
                expectedKey, supplied.getBytes(StandardCharsets.UTF_8))) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "Gateway authentication required.");
            return;
        }
        filterChain.doFilter(request, response);
    }
}
