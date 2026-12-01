# Library Management Platform

A Java 17, Spring Boot microservices backend for a library-management application. The repository currently contains five Spring Boot services: service discovery, an API Gateway, user management, identity/authentication, and book catalog.

## Contents

- [Architecture](#architecture)
- [Services and ports](#services-and-ports)
- [Security model](#security-model)
- [API reference](#api-reference)
- [Request lifecycles](#request-lifecycles)
- [Local development](#local-development)
- [Configuration reference](#configuration-reference)
- [Build and test](#build-and-test)
- [CI and dependency maintenance](#ci-and-dependency-maintenance)
- [Branch workflow](#branch-workflow)

## Architecture

```mermaid
flowchart TD
    Client[Browser or API client] -->|HTTPS in production| Gateway[API Gateway :8080]
    Gateway -->|service lookup| Eureka[Eureka :8761]
    Gateway -->|Gateway key + TLS in production| Identity[Identity Service :8081]
    Gateway -->|Gateway key + TLS in production| User[User Service :8082]
    Gateway -->|Gateway key + JWT for librarian writes| Catalog[Book Catalog Service :8083]
    Identity -->|account identity and credential verification| User
    Identity --> IdentityDB[(Identity PostgreSQL DB)]
    User --> UserDB[(User PostgreSQL DB)]
    Catalog --> CatalogDB[(Catalog PostgreSQL DB)]
    Identity --> Redis[(Redis)]
    Gateway --> Redis
    User --> SMTP[Configured SMTP provider]
    Identity -. registers .-> Eureka
    User -. registers .-> Eureka
    Catalog -. registers .-> Eureka
    Gateway -. registers .-> Eureka
```

**Data ownership**

- **Identity Service** owns refresh-token session records in its PostgreSQL database.
- **User Service** owns user accounts and email-verification OTP records in its PostgreSQL database.
- **Book Catalog Service** owns bibliographic metadata (ISBN, title, author, publisher, category, and description) in a separate PostgreSQL database. It does not own physical copy counts or loans.
- **Redis** stores distributed login-failure/reservation state and Gateway source-address quotas.
- **Eureka** provides service registration and discovery. Access is protected by HTTP Basic authentication; HTTPS is configurable for production.

The Gateway is the intended public API entry point. The identity service and user service should be reachable only on the private application network in production. The repository does not include a complete production ingress, firewall, or all-services Docker Compose deployment.

## Services and ports

| Module | Default port | Responsibility |
|---|---:|---|
| `service-discovery` | 8761 | Eureka registry |
| `api-gateway` | 8080 | API routing, CORS, source-address throttling |
| `identity-service` | 8081 | Login, JWT issuance, refresh-token rotation and logout |
| `user-service` | 8082 | Registration, email verification, credential verification and user profile |
| `book-catalog-service` | 8083 | Public book search/details and ADMIN/LIBRARIAN catalog maintenance |

The ports are configurable through `.env`. The PostgreSQL server is an external prerequisite; create separate databases for Identity, User, and Book Catalog services.

## Security model

### Authentication and sessions

- Login accepts either an email address or username.
- Identity Service resolves that identifier to the canonical User Service UUID before applying the account-level login quota. Email and username aliases for the same account therefore share one failure counter.
- Unknown identifiers use a separate SHA-256-derived key namespace.
- Access tokens are signed with RSA (RS256). The public key is exposed through `/.well-known/jwks.json`.
- Refresh tokens are random values stored as SHA-256 hashes in the Identity Service database. Rotation and token-family revocation are implemented.
- The refresh token is issued in an HTTP-only cookie. A separate readable `LIBRARY_CSRF_TOKEN` cookie is returned for the double-submit CSRF check used by refresh and logout.

### Layered rate limiting

| Layer | Scope | Default limit |
|---|---|---:|
| Identity Service | Failed attempts per canonical account | 5 failures / 15 minutes |
| Identity Service | Concurrent in-flight login checks per account | 1 |
| Identity Service | Canonical account registry | 20,000 identities |
| Identity Service | Unknown login identifiers | Fixed 4,096-bucket namespace, expiring counters |
| Identity Service | Reservation lifetime | 120 seconds |
| API Gateway | All protected public endpoints combined, per direct client address | 120 requests / minute |
| API Gateway | Aggregate budget across all source addresses | 10,000 requests / minute |
| API Gateway | `POST /api/identity/login`, per direct client address | 10 / minute |
| API Gateway | `POST /api/identity/refresh`, per direct client address | 30 / minute |
| API Gateway | `POST /api/users/register`, per direct client address | 5 / minute |
| API Gateway | `POST /api/users/verify`, per direct client address | 10 / minute |
| API Gateway | `POST /api/users/resend-verification`, per direct client address | 3 / minute |

Gateway limits use the immediate TCP peer address by default. If a reverse proxy is used, `X-Forwarded-For` is considered only when the direct peer belongs to `GATEWAY_TRUSTED_PROXY_CIDRS`; the chain is walked from the nearest proxy toward the first untrusted client. Malformed or oversized forwarded chains fall back to the direct peer. Do not list broad or user-controlled networks as trusted proxies. See [SECURITY.md](SECURITY.md) for configuration rules.

Redis failures fail closed for protected Gateway endpoints and identity login. A full canonical-account registry returns HTTP 503 rather than creating unbounded keys. Unknown identifiers do not enter that registry; they share 4,096 fixed expiring buckets. The aggregate Gateway budget returns HTTP 503 when the configured system-wide request budget is exhausted. Per-client and per-endpoint throttles return HTTP 429 with a `Retry-After` header.

### Service security

- Gateway overwrites any client-supplied `X-Gateway-Internal-Key` and injects its own secret on routed API/JWKS requests. Identity and User services reject public API requests without this credential.
- User Service separately validates `X-Internal-Api-Key` on internal authentication endpoints.
- Eureka requires HTTP Basic authentication. Production startup requires an HTTPS registry URL and a configured TLS key store.
- Identity and User service instances can publish secure ports to Eureka; production startup requires HTTPS keystores and secure Eureka instance metadata.
- The Identity-to-User service URL is configurable through `USER_SERVICE_BASE_URL`; production requires HTTPS with normal JVM certificate and hostname validation.
- New registrations are assigned the `MEMBER` role by the User Service. Privileged roles must be granted through a controlled administrative process, not from the public registration request.
- User profile access is JWT-protected and role-checked.
- Book search/detail reads are public through the Gateway; catalog creation, updates, and archival require an ADMIN or LIBRARIAN JWT. Catalog reads and writes have separate per-client Gateway quotas.

See [SECURITY.md](SECURITY.md) for production requirements and vulnerability reporting.

## API reference

All public application requests should be sent through the API Gateway at `http://localhost:8080` during local development, or the HTTPS ingress in production.

| Method | Path | Access | Behavior |
|---|---|---|---|
| POST | `/api/users/register` | Public | Creates an unverified MEMBER account and sends an email verification code when eligible |
| POST | `/api/users/verify` | Public | Verifies the email using a six-digit code |
| POST | `/api/users/resend-verification` | Public | Requests a replacement email code, subject to eligibility and cooldown |
| POST | `/api/identity/login` | Public | Authenticates by email or username; returns an access-token response and refresh/CSRF cookies |
| POST | `/api/identity/refresh` | Refresh and CSRF cookies required | Rotates the refresh token and issues a new access token |
| POST | `/api/identity/logout` | CSRF cookie/header required | Revokes the refresh-token family and clears cookies |
| GET | `/api/users/me` | Bearer JWT | Returns the authenticated user's profile; per-client profile-read quota applies |
| GET | `/api/books` | Public through Gateway | Searches active catalog records with pagination and optional title/author/ISBN/category filters |
| GET | `/api/books/{id}` | Public through Gateway | Returns one active book record |
| POST | `/api/librarian/books` | ADMIN or LIBRARIAN | Creates a catalog record |
| PUT | `/api/librarian/books/{id}` | ADMIN or LIBRARIAN | Updates catalog metadata |
| DELETE | `/api/librarian/books/{id}` | ADMIN or LIBRARIAN | Archives a record without deleting its metadata |
| GET | `/.well-known/jwks.json` | Public | Returns the public signing key set |

### Book catalog search and maintenance

Search active books through the Gateway:

```http
GET /api/books?query=clean&category=Software%20Engineering&page=0&size=20&sortBy=title&direction=asc
```

Create a catalog record as an ADMIN or LIBRARIAN:

```http
POST /api/librarian/books
Authorization: Bearer <access-token>
Content-Type: application/json
```

```json
{
  "isbn": "978-0-306-40615-7",
  "title": "Clean Code",
  "author": "Robert C. Martin",
  "publisher": "Prentice Hall",
  "publicationYear": 2008,
  "category": "Software Engineering",
  "description": "A handbook of agile software craftsmanship.",
  "language": "English",
  "edition": "First"
}
```

The service normalizes ISBN formatting and validates ISBN-10 or ISBN-13 checksums before persistence. ISBN is unique within the catalog. Deactivation is a soft archive; it preserves bibliographic history for future circulation records. Search results expose only active entries and enforce a maximum page size of 100.

### Registration

Request:

```http
POST /api/users/register
Content-Type: application/json
```

```json
{
  "username": "librarymember",
  "email": "member@example.com",
  "password": "Use-a-long-unique-passphrase"
}
```

The registration DTO requires a username between 3 and 50 characters, a valid email address, and a password between 12 and 72 characters. The User Service also enforces BCrypt's 72-byte UTF-8 limit. The public response is `202 Accepted` with a generic message so duplicate-account status is not disclosed.

### Email verification

```http
POST /api/users/verify
Content-Type: application/json
```

```json
{
  "email": "member@example.com",
  "code": "123456"
}
```

The code is six digits. Expiry, failed-attempt limits, and resend cooldown are configured in `.env`.

### Login

```http
POST /api/identity/login
Content-Type: application/json
```

```json
{
  "identifier": "member@example.com",
  "password": "Use-a-long-unique-passphrase"
}
```

The response body contains:

```json
{
  "accessToken": "<JWT>",
  "tokenType": "Bearer",
  "expiresIn": 300,
  "userId": "<user UUID>",
  "authorities": ["MEMBER"]
}
```

The actual `expiresIn` and authorities are returned by the service. The refresh token is not placed in the JSON body; it is sent in the HTTP-only refresh cookie. A separate `LIBRARY_CSRF_TOKEN` cookie is returned for refresh/logout.

### Refresh and logout

For `POST /api/identity/refresh` and `POST /api/identity/logout`, send the cookies received during login and echo the readable CSRF cookie value in the `X-CSRF-TOKEN` request header. A supplied `Origin` header must match `APP_CORS_ALLOWED_ORIGIN`.

### User profile

```http
GET /api/users/me
Authorization: Bearer <access-token>
```

The endpoint accepts the application roles `ADMIN`, `LIBRARIAN`, and `MEMBER`.

## Request lifecycles

### Registration and email verification

```mermaid
sequenceDiagram
    participant Client
    participant Gateway
    participant User as User Service
    participant DB as User PostgreSQL
    participant Mail as SMTP

    Client->>Gateway: POST /api/users/register
    Gateway->>Gateway: Apply source and global quotas
    Gateway->>User: Forward registration
    User->>DB: Check duplicate email/username
    User->>DB: Store user as disabled MEMBER with BCrypt password
    User->>DB: Store hashed OTP and expiry
    User->>Mail: Send verification code
    User-->>Client: 202 Accepted (generic response)
    Client->>Gateway: POST /api/users/verify
    Gateway->>User: Forward verification
    User->>DB: Lock and validate OTP
    User->>DB: Enable user and delete OTP
    User-->>Client: 200 OK
```

### Login

```mermaid
sequenceDiagram
    participant Client
    participant Gateway
    participant Identity as Identity Service
    participant Redis
    participant User as User Service
    participant UserDB as User PostgreSQL
    participant IdentityDB as Identity PostgreSQL

    Client->>Gateway: POST /api/identity/login
    Gateway->>Redis: Check global and login source quota
    Gateway->>Identity: Forward login
    Identity->>User: Resolve email/username to canonical user UUID (internal API key)
    User->>UserDB: Find account by email or username
    User-->>Identity: Canonical UUID or not-found
    Identity->>Redis: Atomically reserve account login attempt
    Identity->>User: Verify password (internal API key)
    User->>UserDB: Check account and BCrypt password
    User-->>Identity: Principal or invalid credentials
    Identity->>Redis: Finalize success/failure reservation
    Identity->>IdentityDB: Store hashed refresh-token session
    Identity-->>Client: JWT body + HTTP-only refresh cookie + CSRF cookie
```

### Book catalog read and librarian write lifecycle

```mermaid
sequenceDiagram
    participant Client
    participant Gateway
    participant Catalog as Book Catalog Service
    participant DB as Catalog PostgreSQL

    Client->>Gateway: GET /api/books?query=...
    Gateway->>Gateway: Apply catalog-read and global client quotas
    Gateway->>Catalog: Forward with Gateway key
    Catalog->>DB: Search active metadata with pagination
    Catalog-->>Client: Paged catalog results
    Client->>Gateway: POST /api/librarian/books + Bearer JWT
    Gateway->>Gateway: Apply catalog-write and global client quotas
    Gateway->>Catalog: Forward with Gateway key and JWT
    Catalog->>Catalog: Validate RS256 issuer, audience and ADMIN/LIBRARIAN role
    Catalog->>DB: Insert/update bibliographic metadata
    Catalog-->>Client: 201 Created / 200 OK
```

### Refresh-token rotation

```mermaid
sequenceDiagram
    participant Client
    participant Gateway
    participant Identity as Identity Service
    participant IdentityDB as Identity PostgreSQL
    participant User as User Service

    Client->>Gateway: POST /api/identity/refresh + cookies + CSRF header
    Gateway->>Identity: Forward refresh
    Identity->>Identity: Validate Origin and double-submit CSRF
    Identity->>IdentityDB: Inspect refresh-token hash and family
    Identity->>User: Confirm current account principal
    Identity->>IdentityDB: Lock old session, revoke it, save replacement hash
    Identity-->>Client: New JWT body + rotated refresh cookie + CSRF cookie
```

## Local development

### Prerequisites

- JDK 17
- Maven 3.9 or compatible Maven Wrapper, if added locally
- PostgreSQL
- Docker Desktop (for the local Redis service)
- An SMTP account or test SMTP server for email verification
- OpenSSL for generating local RSA keys and secrets

### 1. Configure environment

Copy `.env.example` to `.env` at the repository root and replace every `replace_with_...` and `CHANGE_ME` value. The project imports `.env` as a properties file; do not surround values with quotes.

Generate an RSA key pair:

```bash
mkdir -p secrets
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out secrets/private.pem
openssl pkey -in secrets/private.pem -pubout -out secrets/public.pem
```

Generate the internal service API key, Gateway-to-service API key, and Eureka password:

```bash
openssl rand -hex 32
openssl rand -hex 32
```

Use separate generated values for `INTERNAL_SERVICE_API_KEY`, `GATEWAY_INTERNAL_API_KEY`, and `EUREKA_PASSWORD`. Put the Eureka username/password in `EUREKA_DEFAULT_ZONE`:

```text
EUREKA_USERNAME=discovery-client
EUREKA_PASSWORD=<generated 64-character hex secret>
EUREKA_DEFAULT_ZONE=http://discovery-client:<same 64-character hex secret>@localhost:8761/eureka/
INTERNAL_SERVICE_API_KEY=<separate generated secret>
GATEWAY_INTERNAL_API_KEY=<separate generated secret>
```

Hex characters are URL-safe and avoid Basic-auth URL escaping issues.

### 2. Create PostgreSQL databases

Create three databases on your local PostgreSQL instance:

```sql
CREATE DATABASE library_identity;
CREATE DATABASE library_users;
CREATE DATABASE library_catalog;
```

Set `IDENTITY_DB_URL`, `USER_DB_URL`, `DB_USERNAME`, and `DB_PASSWORD` in `.env`. Flyway migrations create the service-owned tables. Hibernate schema mode is `validate`; it does not generate production schema changes.

### 3. Start Redis

```bash
docker compose -f docker-compose.redis.yml up -d
docker exec library-redis redis-cli ping
```

Expected Redis response:

```text
PONG
```

The supplied Compose file is for local development only. It binds Redis to loopback and has no password. Do not expose it to an untrusted network.

### 4. Start the services

Run each command in a separate terminal from the repository root, with the root `.env` file available:

```bash
mvn -pl service-discovery spring-boot:run
mvn -pl user-service spring-boot:run
mvn -pl book-catalog-service spring-boot:run
mvn -pl identity-service spring-boot:run
mvn -pl api-gateway spring-boot:run
```

Start service discovery first, then the services that register with it, and finally the Gateway.

### 5. Test through the Gateway

Use `http://localhost:8080` as the local API base URL. The identity service and user service are application services; clients should not call their ports directly.

## Configuration reference

The complete template is in `.env.example`.

| Variable | Purpose |
|---|---|
| `SERVICE_DISCOVERY_PORT` | Eureka port; default 8761 |
| `EUREKA_USERNAME`, `EUREKA_PASSWORD` | Eureka HTTP Basic credentials |
| `EUREKA_DEFAULT_ZONE` | Authenticated Eureka registry URL used by clients |
| `EUREKA_TLS_ENABLED` | Enable HTTPS on the Eureka server |
| `EUREKA_TLS_KEY_STORE`, `EUREKA_TLS_KEY_STORE_PASSWORD`, `EUREKA_TLS_KEY_STORE_TYPE`, `EUREKA_TLS_KEY_ALIAS` | Eureka TLS key-store settings |
| `API_GATEWAY_PORT` | Gateway port; default 8080 |
| `IDENTITY_SERVICE_PORT` | Identity service port; default 8081 |
| `USER_SERVICE_PORT` | User service port; default 8082 |
| `BOOK_CATALOG_SERVICE_PORT`, `BOOK_CATALOG_DB_URL` | Book Catalog port (8083) and its PostgreSQL database |
| `BOOK_CATALOG_TLS_*`, `BOOK_CATALOG_NON_SECURE_PORT_ENABLED` | Catalog service TLS keystore and secure-port metadata |
| `IDENTITY_DB_URL`, `USER_DB_URL` | Separate PostgreSQL JDBC URLs |
| `DB_USERNAME`, `DB_PASSWORD` | PostgreSQL credentials |
| `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD` | Redis connection settings shared by Identity and Gateway |
| `INTERNAL_SERVICE_API_KEY` | Shared internal API credential for Identity-to-User calls |
| `USER_SERVICE_BASE_URL` | User service base URL; local default `http://user-service`, production requires trusted HTTPS |
| `GATEWAY_INTERNAL_API_KEY` | Secret injected by the Gateway and required by public API endpoints in Identity/User services |
| `GATEWAY_TRUSTED_PROXY_CIDRS` | Exact numeric CIDRs of trusted reverse proxies directly connecting to the Gateway |
| `GATEWAY_RATE_LIMIT_AGGREGATE_PER_MINUTE` | Shared aggregate Gateway budget across source addresses |
| `APP_ENV` | Set to `production` to enforce HTTPS requirements at service startup |
| `IDENTITY_TLS_*`, `USER_TLS_*` | HTTPS keystore and secure-port settings for service instances |
| `REDIS_SSL_ENABLED` | Enables TLS to Redis; required in production |
| `APP_CORS_ALLOWED_ORIGIN` | Exact allowed frontend origin |
| `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_KEY_ID` | JWT validation and signing metadata |
| `JWT_PRIVATE_KEY_PATH`, `JWT_PUBLIC_KEY_PATH` | RSA key pair locations |
| `JWT_ACCESS_TOKEN_TTL_SECONDS`, `JWT_REFRESH_TOKEN_TTL_SECONDS` | Token lifetimes |
| `JWT_REFRESH_COOKIE_SECURE`, `JWT_REFRESH_COOKIE_SAME_SITE` | Cookie security attributes |
| `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_APP_PASSWORD`, `MAIL_FROM` | SMTP configuration |
| `OTP_EXPIRY_MINUTES`, `OTP_MAX_FAILED_ATTEMPTS`, `OTP_RESEND_COOLDOWN_SECONDS` | Email-verification controls |
| `LOGIN_RATE_LIMIT_*` | Identity per-account rate-limit configuration |
| `GATEWAY_RATE_LIMIT_*` | Gateway source-address rate-limit configuration |
| `GATEWAY_RATE_LIMIT_CATALOG_READ_PER_CLIENT`, `GATEWAY_RATE_LIMIT_CATALOG_WRITE_PER_CLIENT` | Catalog read/write quotas per direct client address (defaults 60/20 per minute) |
| `GATEWAY_RATE_LIMIT_PROFILE_READ_PER_CLIENT`, `GATEWAY_RATE_LIMIT_LOGOUT_PER_CLIENT` | Authenticated profile-read and logout quotas (defaults 120/20 per minute) |
| `EUREKA_ALLOWED_CLIENT_CIDRS` | Required private client CIDR allowlist for production Eureka |
| `UNVERIFIED_ACCOUNT_RETENTION_DAYS`, `UNVERIFIED_ACCOUNT_CLEANUP_BATCH_SIZE` | Retention and batch size for abandoned unverified accounts |
| `MAIL_SMTP_STARTTLS_REQUIRED`, `MAIL_SMTP_*_TIMEOUT_MS` | SMTP STARTTLS enforcement and finite mail I/O timeouts |

For production, set `APP_ENV=production`, `JWT_REFRESH_COOKIE_SECURE=true`, enable Identity/User/Book Catalog/Eureka TLS with valid PKCS12 keystores, configure `EUREKA_ALLOWED_CLIENT_CIDRS` with your exact service-network ranges, set `EUREKA_DEFAULT_ZONE` and `USER_SERVICE_BASE_URL` to trusted HTTPS URLs, add `sslmode=verify-full` to all three PostgreSQL URLs, require verified SMTP STARTTLS and timeouts, set `REDIS_SSL_ENABLED=true` with authentication, and keep database, Redis, Eureka, Identity Service, User Service, and Book Catalog ports private. Configure exact proxy CIDRs only when the Gateway is behind a trusted proxy. The Gateway credential is an additional application-layer gate, not a replacement for private networking or TLS.

## Build and test

Build all modules and run the test suites:

```bash
mvn --batch-mode --no-transfer-progress verify
```

Redis integration tests run when `REDIS_TEST_HOST` is set. For a local run after starting the supplied Redis container:

**Linux/macOS**

```bash
REDIS_TEST_HOST=localhost REDIS_TEST_PORT=6379 mvn verify
```

**PowerShell**

```powershell
$env:REDIS_TEST_HOST = "localhost"
$env:REDIS_TEST_PORT = "6379"
mvn verify
```

The GitHub Actions Maven workflow provisions Redis 7.4 as a test service and sets these environment variables.

## CI and dependency maintenance

The workflows in `.github/workflows` provide:

- **Maven CI**: builds all Maven modules and runs unit/integration tests.
- **Semgrep**: Java and OWASP static analysis.
- **Gitleaks**: secret scanning across repository history.
- **CodeQL Java analysis**: CodeQL analysis and SARIF upload.

The required status-check names are `Maven CI`, `Semgrep`, `Gitleaks`, and `CodeQL Java analysis`.

After the corrected `.github/dependabot.yml` is merged into the repository default branch (`main`), it configures weekly version-update pull requests for the Maven modules and GitHub Actions, targeting `development`. A copy on `development` alone does not activate the new configuration because Dependabot reads the file from the default branch. GitHub creates Dependabot security-update pull requests against the default branch (`main`) when security updates are enabled. See the [Dependabot target-branch documentation](https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/customizing-dependabot-prs#targeting-pull-requests-against-a-non-default-branch).

## Branch workflow

- `main`: protected default branch.
- `development`: protected integration branch.
- `feature/*`: feature or hardening work; open a pull request into `development`.
- Promote validated changes from `development` to `main` through a separate pull request.

Keep `.env`, database dumps, private keys, SMTP passwords, API keys, and production certificates out of Git. See [SECURITY.md](SECURITY.md).
