package com.example.demo.controller;

import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
public class JwksController {
    private final RSAKey publicSigningKey;

    public JwksController(@Qualifier("publicSigningKey") RSAKey publicSigningKey) {
        this.publicSigningKey = publicSigningKey;
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> keys() {
        return Map.of("keys", List.of(publicSigningKey.toJSONObject()));
    }
}
