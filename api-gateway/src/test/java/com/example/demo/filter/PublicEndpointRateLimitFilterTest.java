package com.example.demo.filter;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class PublicEndpointRateLimitFilterTest {

    @Test
    void assignsStrictLimitsToSensitivePublicPostEndpoints() {
        PublicEndpointRateLimitFilter filter = new PublicEndpointRateLimitFilter(
                null, new TrustedProxyAddressResolver(""), "test", 60_000, 120, 100, 10, 30, 5, 10, 3, 60, 20, 120, 20);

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
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("catalog-read", 60),
                filter.policyFor("GET", "/api/books"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("catalog-read", 60),
                filter.policyFor("GET", "/api/books/8ed9c2d5-08f1-48ee-a2eb-6a82bf0a6a34"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("catalog-write", 20),
                filter.policyFor("POST", "/api/librarian/books"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("catalog-write", 20),
                filter.policyFor("DELETE", "/api/librarian/books/8ed9c2d5-08f1-48ee-a2eb-6a82bf0a6a34"));
    }

    @Test
    void doesNotThrottleUnlistedPaths() {
        PublicEndpointRateLimitFilter filter = new PublicEndpointRateLimitFilter(
                null, new TrustedProxyAddressResolver(""), "test", 60_000, 120, 100, 10, 30, 5, 10, 3, 60, 20, 120, 20);

        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("profile-read", 120),
                filter.policyFor("GET", "/api/users/me"));
        assertEquals(new PublicEndpointRateLimitFilter.RateLimitPolicy("logout", 20),
                filter.policyFor("POST", "/api/identity/logout"));
        assertNull(filter.policyFor("POST", "/api/users/not-a-public-endpoint"));
    }
}
