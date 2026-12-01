package com.example.demo.dto;

import com.example.demo.entity.Book;

import java.time.LocalDateTime;
import java.util.UUID;

public record BookResponse(
        UUID id, String isbn, String title, String author, String publisher,
        Integer publicationYear, String category, String description, String language,
        String edition, boolean active, LocalDateTime createdAt, LocalDateTime updatedAt
) {
    public static BookResponse from(Book book) {
        return new BookResponse(
                book.getId(), book.getIsbn(), book.getTitle(), book.getAuthor(), book.getPublisher(),
                book.getPublicationYear(), book.getCategory(), book.getDescription(), book.getLanguage(),
                book.getEdition(), book.isActive(), book.getCreatedAt(), book.getUpdatedAt());
    }
}
