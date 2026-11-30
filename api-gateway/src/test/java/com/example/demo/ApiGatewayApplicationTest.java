package com.example.demo;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {
        "API_GATEWAY_PORT=0",
        "APP_CORS_ALLOWED_ORIGIN=http://localhost:5173",
        "eureka.client.register-with-eureka=false",
        "eureka.client.fetch-registry=false"
})
class ApiGatewayApplicationTest {
    @Test
    void contextLoads() {
    }
}
