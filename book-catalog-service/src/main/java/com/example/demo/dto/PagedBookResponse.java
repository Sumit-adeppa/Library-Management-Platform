package com.example.demo.dto;

import java.util.List;

public record PagedBookResponse(
        List<BookResponse> items, int page, int size,
        long totalElements, int totalPages, boolean last
) {
}
