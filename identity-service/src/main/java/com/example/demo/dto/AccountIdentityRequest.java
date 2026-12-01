package com.example.demo.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AccountIdentityRequest(
        @NotBlank @Size(max = 254) String identifier
) {
}
