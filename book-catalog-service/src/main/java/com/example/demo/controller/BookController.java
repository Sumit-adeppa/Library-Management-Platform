package com.example.demo.controller;

import com.example.demo.dto.BookResponse;
import com.example.demo.dto.BookUpsertRequest;
import com.example.demo.dto.PagedBookResponse;
import com.example.demo.service.BookService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.util.UUID;

@RestController
public class BookController {
    private final BookService bookService;

    public BookController(BookService bookService) {
        this.bookService = bookService;
    }

    @GetMapping("/api/books")
    public ResponseEntity<PagedBookResponse> search(
            @RequestParam(required = false) String query,
            @RequestParam(required = false) String category,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "title") String sortBy,
            @RequestParam(defaultValue = "asc") String direction) {
        return ResponseEntity.ok(bookService.search(query, category, page, size, sortBy, direction));
    }

    @GetMapping("/api/books/{id}")
    public ResponseEntity<BookResponse> getById(@PathVariable UUID id) {
        return ResponseEntity.ok(bookService.getById(id));
    }

    @PostMapping("/api/librarian/books")
    public ResponseEntity<BookResponse> create(@Valid @RequestBody BookUpsertRequest request) {
        BookResponse created = bookService.create(request);
        return ResponseEntity.created(URI.create("/api/books/" + created.id())).body(created);
    }

    @PutMapping("/api/librarian/books/{id}")
    public ResponseEntity<BookResponse> update(
            @PathVariable UUID id, @Valid @RequestBody BookUpsertRequest request) {
        return ResponseEntity.ok(bookService.update(id, request));
    }

    @DeleteMapping("/api/librarian/books/{id}")
    public ResponseEntity<Void> archive(@PathVariable UUID id) {
        bookService.archive(id);
        return ResponseEntity.noContent().build();
    }
}
