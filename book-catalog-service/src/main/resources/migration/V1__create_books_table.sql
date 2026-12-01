-- Book metadata is owned by Book Catalog Service. Physical copy counts and loans
-- belong to later, separate inventory/circulation services.
CREATE TABLE IF NOT EXISTS books (
    id UUID PRIMARY KEY,
    isbn VARCHAR(20) NOT NULL,
    title VARCHAR(200) NOT NULL,
    author VARCHAR(200) NOT NULL,
    publisher VARCHAR(200),
    publication_year INTEGER,
    category VARCHAR(80) NOT NULL,
    description VARCHAR(2000),
    language VARCHAR(50) NOT NULL DEFAULT 'English',
    edition VARCHAR(50),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    CONSTRAINT uk_books_isbn UNIQUE (isbn)
);

CREATE INDEX IF NOT EXISTS idx_books_title ON books (title);
CREATE INDEX IF NOT EXISTS idx_books_author ON books (author);
CREATE INDEX IF NOT EXISTS idx_books_category_active ON books (category, active);
CREATE INDEX IF NOT EXISTS idx_books_active_created_at ON books (active, created_at DESC);
