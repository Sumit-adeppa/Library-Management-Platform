package com.example.demo;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = "app.jwt.public-key-path=classpath:test-keys/public.pem")
public class UserServiceApplicationTest {
    @Test
    void contextLoads() {}
}