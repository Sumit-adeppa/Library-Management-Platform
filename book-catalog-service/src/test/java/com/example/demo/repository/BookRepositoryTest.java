package com.example.demo.repository;

import com.example.demo.entity.Book;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;

@DataJpaTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:book-catalog-repository-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.flyway.enabled=false",
        "spring.jpa.hibernate.ddl-auto=create-drop"
})
class BookRepositoryTest {
    @Autowired
    private BookRepository repository;

    @Test
    void searchTreatsEscapedLikeWildcardsAsLiteralCharacters() {
        repository.save(book("9780306406157", "Practical Guide to 100% Coverage"));
        repository.save(book("9780132350884", "Practical Guide to 100X Coverage"));

        Page<Book> result = repository.searchActive(
                "100!%", null, null, PageRequest.of(0, 20));

        assertEquals(1, result.getTotalElements());
        assertEquals("Practical Guide to 100% Coverage", result.getContent().get(0).getTitle());
    }

    @Test
    void findsBooksUsingFormattedIsbnSearchInput() {
        repository.save(book("9780306406157", "Clean Code"));

        Page<Book> result = repository.searchActive(
                "978-0-306-40615-7", "9780306406157", null, PageRequest.of(0, 20));

        assertEquals(1, result.getTotalElements());
        assertEquals("Clean Code", result.getContent().get(0).getTitle());
    }

    private Book book(String isbn, String title) {
        Book book = new Book();
        book.setIsbn(isbn);
        book.setTitle(title);
        book.setAuthor("Test Author");
        book.setCategory("Testing");
        return book;
    }
}
