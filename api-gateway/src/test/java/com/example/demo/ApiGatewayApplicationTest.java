package com.example.demo;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {
        "API_GATEWAY_PORT=0",
        "APP_CORS_ALLOWED_ORIGIN=http://localhost:5173",
        "GATEWAY_INTERNAL_API_KEY=test-gateway-api-key-that-is-at-least-32-characters",
        "APP_ENV=development",
        "eureka.client.register-with-eureka=false",
        "eureka.client.fetch-registry=false"
})
class ApiGatewayApplicationTest {
    @Test
    void contextLoads() {
    }
}
