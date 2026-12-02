package com.example.demo.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GatewayRequestAuthenticationFilterTest {
    private static final String SECRET = "a-very-long-test-gateway-key-123456789";

    @Test
    void rejectsDirectIdentityApiRequestWithoutGatewayCredential() throws Exception {
        GatewayRequestAuthenticationFilter filter = new GatewayRequestAuthenticationFilter(SECRET);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/identity/login");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean reachedController = new AtomicBoolean();

        filter.doFilter(request, response, (req, res) -> reachedController.set(true));

        assertEquals(403, response.getStatus());
        assertFalse(reachedController.get());
    }

    @Test
    void allowsDirectHealthProbeWithoutGatewayCredential() throws Exception {
        GatewayRequestAuthenticationFilter filter = new GatewayRequestAuthenticationFilter(SECRET);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/actuator/health");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean reachedHealthEndpoint = new AtomicBoolean();

        filter.doFilter(request, response, (req, res) -> reachedHealthEndpoint.set(true));

        assertEquals(200, response.getStatus());
        assertTrue(reachedHealthEndpoint.get());
    }

    @Test
    void acceptsRequestWithGatewayCredential() throws Exception {
        GatewayRequestAuthenticationFilter filter = new GatewayRequestAuthenticationFilter(SECRET);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/identity/login");
        request.addHeader("X-Gateway-Internal-Key", SECRET);
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean reachedController = new AtomicBoolean();

        filter.doFilter(request, response, (req, res) -> reachedController.set(true));

        assertEquals(200, response.getStatus());
        assertTrue(reachedController.get());
    }
}
