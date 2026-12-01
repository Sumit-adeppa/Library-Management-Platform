package com.example.demo;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {\n        "app.discovery.username=test-discovery-client",\n        "app.discovery.password=test-discovery-password-at-least-32-characters"\n})
public class ServiceDiscoveryApplicationTest {
    @Test
    void contextLoads() {
    }
}
