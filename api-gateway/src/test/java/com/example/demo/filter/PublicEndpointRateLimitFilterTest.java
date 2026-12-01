package com.example.demo.filter;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class PublicEndpointRateLimitFilterTest {

    @Test
    void assignsStrictLimitsToSensitivePublicPostEndpoints() {
        PublicEndpointRateLimitFilter filter = new PublicEndpointRateLimitFilter(
                null, new TrustedProxyAddressResolver(""), "test", 60_000, 120, 100, 10, 30, 5, 10, 3);

        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("login", 10),
                filter.policyFor("POST", "/api/identity/login"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("refresh", 30),
                filter.policyFor("POST", "/api/identity/refresh"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("registration", 5),
                filter.policyFor("POST", "/api/users/register"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("verification", 10),
                filter.policyFor("POST", "/api/users/verify"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("resend", 3),
                filter.policyFor("POST", "/api/users/resend-verification"));
    }

    @Test
    void doesNotThrottleReadRequestsOrUnlistedPaths() {
        PublicEndpointRateLimitFilter filter = new PublicEndpointRateLimitFilter(
                null, new TrustedProxyAddressResolver(""), "test", 60_000, 120, 100, 10, 30, 5, 10, 3);

        assertNull(filter.policyFor("GET", "/api/users/me"));
        assertNull(filter.policyFor("POST", "/api/users/not-a-public-endpoint"));
    }
}
