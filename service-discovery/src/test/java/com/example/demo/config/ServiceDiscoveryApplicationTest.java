package com.example.demo.config;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.util.matcher.RequestMatcher;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties = {
        "app.environment=development",
        "app.discovery.username=test-discovery-client",
        "app.discovery.password=test-discovery-password-at-least-32-characters"
})
class ServiceDiscoveryApplicationTest {
    @Test
    void contextLoads() {
    }

    @Test
    void discoveryClientAllowlistMatchesConfiguredNetworkOnly() {
        RequestMatcher matcher = SecurityConfig.createClientNetworkMatcher("10.20.0.0/16,192.0.2.10/32");

        MockHttpServletRequest allowed = new MockHttpServletRequest();
        allowed.setRemoteAddr("10.20.4.8");
        MockHttpServletRequest denied = new MockHttpServletRequest();
        denied.setRemoteAddr("198.51.100.7");

        assertTrue(matcher.matches(allowed));
        assertFalse(matcher.matches(denied));
    }

    @Test
    void emptyDiscoveryAllowlistIsPermissiveOnlyForLocalMode() {
        RequestMatcher matcher = SecurityConfig.createClientNetworkMatcher("");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("198.51.100.7");
        assertTrue(matcher.matches(request));
    }

    @Test
    void rejectsUnknownApplicationEnvironment() {
        assertThrows(IllegalStateException.class,
                () -> SecurityConfig.validateEnvironment("staging"));
        assertThrows(IllegalStateException.class,
                () -> SecurityConfig.validateEnvironment("UNSET"));
        assertThrows(IllegalStateException.class,
                () -> SecurityConfig.validateEnvironment(null));
        assertThrows(IllegalStateException.class,
                () -> SecurityConfig.validateEnvironment(""));
    }

    @Test
    void acceptsOnlyExplicitSupportedEnvironments() {
        assertEquals("development", SecurityConfig.validateEnvironment(" DEVELOPMENT "));
        assertEquals("production", SecurityConfig.validateEnvironment("Production"));
    }

    @Test
    void invalidDiscoveryCidrIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> SecurityConfig.createClientNetworkMatcher("not-a-cidr"));
    }
}
