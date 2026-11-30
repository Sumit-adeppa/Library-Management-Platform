package com.example.demo.dto;

import java.util.List;
import java.util.UUID;

public record AccessTokenResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        UUID userId,
        List<String> authorities
) {
    public AccessTokenResponse {
        authorities = List.copyOf(authorities);
    }
}
