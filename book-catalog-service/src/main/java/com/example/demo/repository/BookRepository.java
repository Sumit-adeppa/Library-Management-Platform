package com.example.demo.repository;

import com.example.demo.entity.Book;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface BookRepository extends JpaRepository<Book, UUID> {
    boolean existsByIsbn(String isbn);
    boolean existsByIsbnAndIdNot(String isbn, UUID id);
    Optional<Book> findByIdAndActiveTrue(UUID id);

    @Query("""
            SELECT b FROM Book b
            WHERE b.active = true
              AND (:query IS NULL
                   OR LOWER(b.title) LIKE LOWER(CONCAT('%', :query, '%')) ESCAPE '!'
                   OR LOWER(b.author) LIKE LOWER(CONCAT('%', :query, '%')) ESCAPE '!'
                   OR (:isbn IS NOT NULL AND b.isbn = :isbn))
              AND (:category IS NULL OR LOWER(b.category) = LOWER(:category))
            """)
    Page<Book> searchActive(
            @Param("query") String query,
            @Param("isbn") String isbn,
            @Param("category") String category,
            Pageable pageable);
}
