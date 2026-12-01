package com.example.demo.repository;

import com.example.demo.entity.Book;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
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
                "100!%", null, PageRequest.of(0, 20));

        assertEquals(1, result.getTotalElements());
        assertEquals("Practical Guide to 100% Coverage", result.getContent().getFirst().getTitle());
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
