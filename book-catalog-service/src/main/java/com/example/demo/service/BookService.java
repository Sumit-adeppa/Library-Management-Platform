package com.example.demo.service;

import com.example.demo.dto.BookResponse;
import com.example.demo.dto.BookUpsertRequest;
import com.example.demo.dto.PagedBookResponse;
import com.example.demo.entity.Book;
import com.example.demo.repository.BookRepository;
import org.springframework.data.domain.*;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@Service
@Transactional
public class BookService {
    private static final Set<String> ALLOWED_SORT_FIELDS =
            Set.of("title", "author", "category", "publicationYear", "createdAt");
    private static final int MAX_QUERY_LENGTH = 100;
    private static final int MAX_CATEGORY_LENGTH = 80;
    private static final long MAX_SEARCH_OFFSET = 100_000L;

    private final BookRepository repository;

    public BookService(BookRepository repository) {
        this.repository = repository;
    }

    @Transactional(readOnly = true)
    public PagedBookResponse search(
            String query, String category, int page, int size, String sortBy, String direction) {
        if (page < 0 || size < 1 || size > 100) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "Page must be zero or greater and size must be between 1 and 100.");
        }
        if ((long) page * size > MAX_SEARCH_OFFSET) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "The requested search offset exceeds the supported limit.");
        }

        String sortField = sortBy == null || sortBy.isBlank() ? "title" : sortBy.trim();
        if (!ALLOWED_SORT_FIELDS.contains(sortField)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported sort field.");
        }

        Sort.Direction sortDirection;
        try {
            sortDirection = Sort.Direction.fromString(
                    direction == null || direction.isBlank() ? "asc" : direction);
        } catch (IllegalArgumentException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Sort direction must be asc or desc.");
        }

        String normalizedQuery = normalizeSearchQuery(query);
        String normalizedIsbn = normalizeSearchIsbn(query);
        String normalizedCategory = normalizeSearchCategory(category);
        Pageable pageable = PageRequest.of(page, size, Sort.by(sortDirection, sortField));
        Page<BookResponse> mapped = repository.searchActive(
                        normalizedQuery, normalizedIsbn, normalizedCategory, pageable)
                .map(BookResponse::from);

        return new PagedBookResponse(
                mapped.getContent(), mapped.getNumber(), mapped.getSize(),
                mapped.getTotalElements(), mapped.getTotalPages(), mapped.isLast());
    }

    @Transactional(readOnly = true)
    public BookResponse getById(UUID id) {
        return repository.findByIdAndActiveTrue(id)
                .map(BookResponse::from)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Book was not found."));
    }

    public BookResponse create(BookUpsertRequest request) {
        String isbn = normalizeAndValidateIsbn(request.isbn());
        if (repository.existsByIsbn(isbn)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A book with this ISBN already exists.");
        }
        Book book = new Book();
        apply(book, request, isbn);
        return BookResponse.from(repository.save(book));
    }

    public BookResponse update(UUID id, BookUpsertRequest request) {
        Book book = findActiveEntity(id);
        String isbn = normalizeAndValidateIsbn(request.isbn());
        if (repository.existsByIsbnAndIdNot(isbn, id)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A book with this ISBN already exists.");
        }
        apply(book, request, isbn);
        return BookResponse.from(repository.save(book));
    }

    public void archive(UUID id) {
        Book book = findActiveEntity(id);
        book.setActive(false);
        repository.save(book);
    }

    private Book findActiveEntity(UUID id) {
        return repository.findByIdAndActiveTrue(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Book was not found."));
    }

    private void apply(Book book, BookUpsertRequest request, String isbn) {
        book.setIsbn(isbn);
        book.setTitle(request.title().trim());
        book.setAuthor(request.author().trim());
        book.setPublisher(cleanNullable(request.publisher()));
        book.setPublicationYear(request.publicationYear());
        book.setCategory(request.category().trim());
        book.setDescription(cleanNullable(request.description()));
        book.setLanguage(request.language() == null || request.language().isBlank()
                ? "English" : request.language().trim());
        book.setEdition(cleanNullable(request.edition()));
        book.setActive(true);
    }

    private String normalizeSearchQuery(String value) {
        String normalized = normalizeSearchTerm(value, MAX_QUERY_LENGTH, "query");
        if (normalized == null) {
            return null;
        }
        // The repository uses ! as the LIKE escape character. Treat user-supplied
        // wildcard characters literally so a public search cannot turn into a
        // deliberately broad match.
        return normalized.replace("!", "!!")
                .replace("%", "!%")
                .replace("_", "!_");
    }

    private String normalizeSearchIsbn(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }

        String isbn = value.replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        boolean isbn13 = isbn.length() == 13 && isbn.chars().allMatch(Character::isDigit);
        boolean isbn10 = isbn.length() == 10
                && isbn.substring(0, 9).chars().allMatch(Character::isDigit)
                && (Character.isDigit(isbn.charAt(9)) || isbn.charAt(9) == 'X');
        return isbn13 || isbn10 ? isbn : null;
    }

    private String normalizeSearchCategory(String value) {
        return normalizeSearchTerm(value, MAX_CATEGORY_LENGTH, "category");
    }

    private String normalizeSearchTerm(String value, int maximumLength, String fieldName) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        if (normalized.length() > maximumLength) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, fieldName + " must not exceed " + maximumLength + " characters.");
        }
        return normalized;
    }

    private String cleanNullable(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String normalizeAndValidateIsbn(String raw) {
        String isbn = raw.replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        if (isbn.length() == 13 && isbn.chars().allMatch(Character::isDigit)) {
            int sum = 0;
            for (int i = 0; i < 12; i++) {
                sum += Character.digit(isbn.charAt(i), 10) * (i % 2 == 0 ? 1 : 3);
            }
            int checkDigit = (10 - (sum % 10)) % 10;
            if (checkDigit == Character.digit(isbn.charAt(12), 10)) return isbn;
        } else if (isbn.length() == 10
                && isbn.substring(0, 9).chars().allMatch(Character::isDigit)
                && (Character.isDigit(isbn.charAt(9)) || isbn.charAt(9) == 'X')) {
            int sum = 0;
            for (int i = 0; i < 10; i++) {
                char current = isbn.charAt(i);
                int value = current == 'X' ? 10 : Character.digit(current, 10);
                sum += (10 - i) * value;
            }
            if (sum % 11 == 0) return isbn;
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ISBN must be a valid ISBN-10 or ISBN-13 value.");
    }
}
