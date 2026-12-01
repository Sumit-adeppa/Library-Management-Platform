package com.example.demo;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {
        "app.discovery.username=test-discovery-client",
        "app.discovery.password=test-discovery-password-at-least-32-characters"
})
class ServiceDiscoveryApplicationTest {
    @Test
    void contextLoads() {
    }
}
