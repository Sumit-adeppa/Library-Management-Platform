package com.example.demo.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record BookUpsertRequest(
        @NotBlank @Size(min = 10, max = 20)
        @Pattern(regexp = "^[0-9Xx -]+$", message = "ISBN may contain only digits, X, spaces, and hyphens.")
        String isbn,
        @NotBlank @Size(max = 200) String title,
        @NotBlank @Size(max = 200) String author,
        @Size(max = 200) String publisher,
        @Min(1450) @Max(2200) Integer publicationYear,
        @NotBlank @Size(max = 80) String category,
        @Size(max = 2000) String description,
        @Size(max = 50) String language,
        @Size(max = 50) String edition
) {
}
