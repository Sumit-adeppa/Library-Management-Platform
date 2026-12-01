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
    void rejectsDirectUserApiRequestWithoutGatewayCredential() throws Exception {
        GatewayRequestAuthenticationFilter filter = new GatewayRequestAuthenticationFilter(SECRET);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/users/register");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean reachedController = new AtomicBoolean();

        filter.doFilter(request, response, (req, res) -> reachedController.set(true));

        assertEquals(403, response.getStatus());
        assertFalse(reachedController.get());
    }

    @Test
    void acceptsGatewayRequestAndLeavesInternalApiKeyPathForItsOwnGuard() throws Exception {
        GatewayRequestAuthenticationFilter filter = new GatewayRequestAuthenticationFilter(SECRET);
        MockHttpServletRequest publicRequest = new MockHttpServletRequest("GET", "/api/users/me");
        publicRequest.addHeader("X-Gateway-Internal-Key", SECRET);
        MockHttpServletResponse publicResponse = new MockHttpServletResponse();
        AtomicBoolean publicReached = new AtomicBoolean();

        filter.doFilter(publicRequest, publicResponse, (req, res) -> publicReached.set(true));

        MockHttpServletRequest internalRequest =
                new MockHttpServletRequest("POST", "/internal/authentication/verify");
        MockHttpServletResponse internalResponse = new MockHttpServletResponse();
        AtomicBoolean internalReached = new AtomicBoolean();
        filter.doFilter(internalRequest, internalResponse, (req, res) -> internalReached.set(true));

        assertTrue(publicReached.get());
        assertTrue(internalReached.get());
    }
}
