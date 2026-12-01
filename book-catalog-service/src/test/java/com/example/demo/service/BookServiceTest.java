package com.example.demo.service;

import com.example.demo.dto.BookResponse;
import com.example.demo.dto.BookUpsertRequest;
import com.example.demo.entity.Book;
import com.example.demo.repository.BookRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class BookServiceTest {
    @Mock
    private BookRepository repository;

    @InjectMocks
    private BookService service;

    @Test
    void createNormalizesAValidIsbnAndPersistsBookMetadata() {
        when(repository.existsByIsbn("9780306406157")).thenReturn(false);
        when(repository.save(any(Book.class))).thenAnswer(invocation -> invocation.getArgument(0));

        BookResponse created = service.create(request("978-0-306-40615-7"));

        assertEquals("9780306406157", created.isbn());
        assertEquals("Clean Code", created.title());
        assertEquals("English", created.language());
        verify(repository).save(any(Book.class));
    }

    @Test
    void rejectsAnAlreadyRegisteredIsbn() {
        when(repository.existsByIsbn("9780306406157")).thenReturn(true);
        ResponseStatusException exception = assertThrows(
                ResponseStatusException.class, () -> service.create(request("9780306406157")));
        assertEquals(HttpStatus.CONFLICT, exception.getStatusCode());
    }

    @Test
    void rejectsAnInvalidIsbnChecksum() {
        ResponseStatusException exception = assertThrows(
                ResponseStatusException.class, () -> service.create(request("9780306406158")));
        assertEquals(HttpStatus.BAD_REQUEST, exception.getStatusCode());
    }

    @Test
    void archivesARecordWithoutDeletingItsMetadata() {
        UUID id = UUID.randomUUID();
        Book book = new Book();
        book.setId(id);
        book.setIsbn("9780306406157");
        book.setActive(true);
        when(repository.findByIdAndActiveTrue(id)).thenReturn(Optional.of(book));
        when(repository.save(book)).thenReturn(book);

        service.archive(id);

        assertFalse(book.isActive());
        verify(repository).save(book);
    }


    @Test
    void rejectsOverlongPublicSearchTermsBeforeQueryingTheDatabase() {
        ResponseStatusException longQuery = assertThrows(
                ResponseStatusException.class,
                () -> service.search("q".repeat(101), null, 0, 20, "title", "asc"));
        ResponseStatusException longCategory = assertThrows(
                ResponseStatusException.class,
                () -> service.search(null, "c".repeat(81), 0, 20, "title", "asc"));

        assertEquals(HttpStatus.BAD_REQUEST, longQuery.getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, longCategory.getStatusCode());
        verifyNoInteractions(repository);
    }

    @Test
    void rejectsExcessiveSearchOffsetsBeforeQueryingTheDatabase() {
        ResponseStatusException exception = assertThrows(
                ResponseStatusException.class,
                () -> service.search(null, null, 10_001, 10, "title", "asc"));

        assertEquals(HttpStatus.BAD_REQUEST, exception.getStatusCode());
        verifyNoInteractions(repository);
    }

    @Test
    void treatsLikeWildcardCharactersAsLiteralSearchText() {
        when(repository.searchActive(eq("C!%!_!!"), isNull(), isNull(), any()))
                .thenReturn(org.springframework.data.domain.Page.empty());

        service.search("C%_!", null, 0, 20, "title", "asc");

        verify(repository).searchActive(eq("C!%!_!!"), isNull(), isNull(), any());
    }

    @Test
    void normalizesFormattedIsbnSearchWithoutChangingTheTitleAuthorSearchTerm() {
        when(repository.searchActive(
                eq("978-0-306-40615-7"), eq("9780306406157"), isNull(), any()))
                .thenReturn(org.springframework.data.domain.Page.empty());

        service.search("978-0-306-40615-7", null, 0, 20, "title", "asc");

        verify(repository).searchActive(
                eq("978-0-306-40615-7"), eq("9780306406157"), isNull(), any());
    }

    private BookUpsertRequest request(String isbn) {
        return new BookUpsertRequest(
                isbn, "Clean Code", "Robert C. Martin", "Prentice Hall", 2008,
                "Software Engineering", "A handbook of agile software craftsmanship.",
                null, "First");
    }
}
