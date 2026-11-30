package com.example.demo.dto;

import java.util.List;
import java.util.UUID;

public record CredentialPrincipalResponse(
        UUID userId,
        List<String> authorities
) {
    public CredentialPrincipalResponse {
        authorities = List.copyOf(authorities);
    }
}
