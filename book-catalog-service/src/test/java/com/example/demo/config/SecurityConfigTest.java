package com.example.demo.config;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityConfigTest {
    @Test
    void onlyExplicitBearerAuthorizationRequestsBypassCsrfTokenCheck() {
        MockHttpServletRequest bearer = new MockHttpServletRequest();
        bearer.addHeader("Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.test.signature");
        assertTrue(SecurityConfig.hasBearerAuthorization(bearer));

        MockHttpServletRequest noAuthorization = new MockHttpServletRequest();
        assertFalse(SecurityConfig.hasBearerAuthorization(noAuthorization));

        MockHttpServletRequest basic = new MockHttpServletRequest();
        basic.addHeader("Authorization", "Basic dXNlcjpwYXNz");
        assertFalse(SecurityConfig.hasBearerAuthorization(basic));

        MockHttpServletRequest emptyBearer = new MockHttpServletRequest();
        emptyBearer.addHeader("Authorization", "Bearer   ");
        assertFalse(SecurityConfig.hasBearerAuthorization(emptyBearer));
    }
}
