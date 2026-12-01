# Security Policy

## Supported code

Security fixes are developed against the latest code on:

- `main`
- `development`

Please verify a report against the latest commit on one of these branches before submitting it. Older feature branches may not contain current security controls.

## Reporting a vulnerability

Please do not publish an unpatched vulnerability in a public GitHub issue, discussion, pull request, or social post.

1. Use GitHub's private **Report a vulnerability** option for this repository if private vulnerability reporting is enabled.
2. If that option is unavailable, contact the repository owner privately through GitHub before sharing technical details.
3. Do not include live passwords, API keys, refresh tokens, OTP values, private keys, database exports, or other personal data in a report.

Please include the affected branch/commit, component and file path, a concise description of the security boundary involved, the realistic impact, and a safe way for the maintainer to reproduce the behavior in a local test environment. Redact identifiers and secrets from logs.

## Security architecture and controls

The project is a multi-service Spring Boot application:

- **API Gateway** is the intended public application entry point.
- **Identity Service** manages login, JWT issuance, refresh-token rotation, and logout.
- **User Service** manages user accounts, email verification, credential verification, and user profiles.
- **Book Catalog Service** manages bibliographic metadata in its own PostgreSQL database; physical inventory and loans are separate future service boundaries.
- **Eureka** provides service discovery.
- **Redis** stores distributed login reservations/failure counters and Gateway source-address quotas.
- **PostgreSQL** stores User Service, Identity Service, and Book Catalog data in separate service-owned databases.

Controls present in the source include:

- RSA-signed RS256 access tokens with issuer and audience validation.
- Hashed refresh-token storage, rotation, and refresh-token family revocation on reuse.
- HTTP-only refresh cookies and double-submit CSRF checks for refresh/logout.
- BCrypt password hashing, generic registration responses for duplicate accounts, hashed OTP storage, OTP expiry, failed-attempt limits, and resend cooldowns.
- Internal User Service authentication using `X-Internal-Api-Key`.
- Canonical login-account resolution: email and username aliases map to the same internal user UUID before account-level login limiting.
- Atomic Redis login reservations and per-account failed-login counters.
- Unknown login identifiers use a fixed set of 4,096 expiring buckets and do not consume canonical-account registry entries.
- Gateway Redis quotas for login, refresh, logout, registration, verification, resend, authenticated profile reads, and catalog operations, plus an aggregate request budget shared across all source addresses.
- Trusted-proxy parsing: forwarded client IPs are accepted only from explicitly configured proxy CIDRs; untrusted peers cannot override their source address with forwarded headers.
- Gateway-to-service authentication: the Gateway replaces caller-supplied gateway-key headers with its configured secret, and Identity/User public API paths reject requests without that secret.
- HTTP Basic authentication on the Eureka registry, with production startup checks for HTTPS and secure service registration.
- Production startup checks requiring TLS for Redis, Eureka, Identity/User service instance traffic, and Book Catalog service traffic.
- Public catalog reads, privileged catalog writes, authenticated profile reads, and logout requests have separate Redis-backed per-client quotas at the Gateway.
- Maven CI, Semgrep, Gitleaks, and CodeQL workflows.

## Required production deployment controls

The code controls above do not replace infrastructure security. Before exposing this application to real users, configure and verify the following.

### Network boundaries

- Expose only the HTTPS ingress or API Gateway to the public internet.
- Keep Identity Service, User Service, Book Catalog Service, Eureka, Redis, and all service-owned PostgreSQL databases on private networks.
- Firewall service ports so clients cannot bypass the Gateway; backend services also require the Gateway credential on public API paths, but this shared-key check does not replace network isolation.
- Allow only the API Gateway to reach public Identity/User API paths. Identity-to-User internal authentication endpoints remain separately protected by `X-Internal-Api-Key`.
- Restrict access to the Eureka dashboard and registry endpoints to service-network clients. In production, configure the required `EUREKA_ALLOWED_CLIENT_CIDRS` value; Eureka rejects registry requests from addresses outside that CIDR allowlist even when HTTP Basic credentials are supplied.
- Use TLS or service-mesh mTLS from the Gateway to Eureka-registered Identity/User service instances; secure Eureka instance metadata makes the load balancer select the HTTPS service port when enabled.

### Reverse proxies and client addresses

The Gateway rate limiter uses the **direct TCP peer address** unless that peer is inside an explicitly configured `GATEWAY_TRUSTED_PROXY_CIDRS` range. Only then does it inspect `X-Forwarded-For`. It walks the chain from right to left, removing trusted proxy hops and selecting the first untrusted address. The header is limited in size and hop count; malformed values fall back to the direct peer. CIDRs must be numeric IPv4/IPv6 literals.

If the Gateway is behind a reverse proxy or load balancer, configure only the exact proxy address or narrowly scoped subnet that directly connects to it. Do not trust broad private networks or values supplied by users. Ensure network policy prevents non-proxy clients from connecting through a trusted-proxy address.

Even with application-level resolution, use an ingress/WAF for bot controls and ensure only the trusted ingress can connect to the Gateway. If no reverse proxy is used, leave `GATEWAY_TRUSTED_PROXY_CIDRS` empty.

### Rate-limit capacity and availability

Default application limits are:

| Control | Default |
|---|---:|
| Failed login attempts per canonical account | 5 per 15 minutes |
| In-flight login reservations per account | 1 |
| Canonical account identities tracked by Identity Service | 20,000 |
| Unknown login identifier storage | Fixed 4,096 expiring buckets |
| Login reservation TTL | 120 seconds |
| Gateway per-client global quota | 120 per minute |
| Gateway aggregate budget across all source addresses | 10,000 per minute |
| Gateway login quota per direct client address | 10 per minute |
| Gateway refresh quota per direct client address | 30 per minute |
| Gateway registration quota per direct client address | 5 per minute |
| Gateway email-verification quota per direct client address | 10 per minute |
| Gateway resend-verification quota per direct client address | 3 per minute |
| Gateway profile-read quota per direct client address | 120 per minute |
| Gateway logout quota per direct client address | 20 per minute |

A request over a quota receives HTTP 429. If Redis is unavailable, protected login and Gateway requests fail closed with HTTP 503. When the Identity Service account registry reaches its configured capacity, new account identities receive HTTP 503 rather than creating unbounded Redis keys.

The canonical-account registry cap bounds registered account keys. Unknown identifiers use 4,096 fixed buckets with expiring reservations/counters, so attacker-controlled identifier strings cannot allocate one Redis key per value. The Gateway also enforces a shared aggregate budget across all client addresses. These are resource safeguards, not complete botnet or distributed-denial-of-service defenses. Use upstream WAF/bot controls, global capacity monitoring, and alerts for HTTP 503 responses due to budget or registry saturation.

### Redis

- Do not expose Redis on a public interface.
- Use authentication/ACLs and private networking in production.
- Configure `REDIS_PASSWORD` or the deployment's equivalent Redis authentication mechanism.
- Set `REDIS_SSL_ENABLED=true` in production. The Gateway and Identity Service startup validators refuse production mode when Redis TLS or authentication is missing.
- Monitor memory, eviction, connection errors, and rate-limit capacity responses.
- The supplied `docker-compose.redis.yml` is for local development only. It binds to loopback and intentionally has no password.

### Eureka and service-to-service communication

- Configure unique, high-entropy `EUREKA_USERNAME` and `EUREKA_PASSWORD` values. The local example uses URL-safe hexadecimal credentials.
- The clients use `EUREKA_DEFAULT_ZONE` with embedded HTTP Basic credentials. Do not commit that URL when it contains real credentials.
- Use HTTPS for Eureka in production by enabling `EUREKA_TLS_ENABLED`, configuring its key store, using an HTTPS `EUREKA_DEFAULT_ZONE`, and ensuring clients trust the server certificate. Production startup refuses HTTP Eureka registry URLs.
- Enable `IDENTITY_TLS_ENABLED`, `USER_TLS_ENABLED`, and `BOOK_CATALOG_TLS_ENABLED`, configure the respective keystores, set secure Eureka instance metadata, and disable non-secure service ports in production.
- Set `EUREKA_ALLOWED_CLIENT_CIDRS` to the exact private service-network CIDRs permitted to access Eureka. Production Eureka startup rejects an empty list and registry requests from outside the configured CIDRs are denied.
- Set `USER_SERVICE_BASE_URL` to a trusted HTTPS endpoint in production and configure the service JVM trust store for its certificate. `APP_ENV=production` or `REQUIRE_USER_SERVICE_HTTPS=true` rejects an HTTP User Service URL. The local default `http://user-service` is for development only.
- The Gateway and Identity/User services use HTTPS and the JVM's normal certificate/hostname validation. Do not disable certificate verification or install trust-all clients.
- The `X-Gateway-Internal-Key` is a shared application credential. Keep Gateway-to-service traffic on private networks and encrypt it with TLS or service-mesh mTLS; the header is not a substitute for transport encryption.
- The internal API key is shared by Identity Service and User Service. Store it in a secret manager, restrict network access to internal endpoints, and rotate it through a coordinated service deployment.

### PostgreSQL and SMTP

- Set `sslmode=verify-full` on each production `IDENTITY_DB_URL`, `USER_DB_URL`, and `BOOK_CATALOG_DB_URL`. Install the issuing CA in the service JVM trust store and use hostnames that match the database certificates. Each service refuses production startup when its JDBC URL does not explicitly require `sslmode=verify-full`.
- Configure SMTP with STARTTLS enabled and required, server identity checking enabled, and finite connection/read/write timeouts. User Service refuses production startup when these properties are missing or disabled.
- `UNVERIFIED_ACCOUNT_RETENTION_DAYS` defaults to 7. Old unverified accounts and their OTP rows are deleted in batches of at most `UNVERIFIED_ACCOUNT_CLEANUP_BATCH_SIZE` per cleanup run.

### JWT, cookies, CORS, and secrets

- Keep the RSA private key outside source control and restrict its filesystem/secret-manager access.
- Use a key pair of at least 2048 bits. The application validates the configured pair at startup.
- Set `JWT_REFRESH_COOKIE_SECURE=true` in HTTPS deployments. Identity Service refuses production startup if this is false.
- Set `APP_CORS_ALLOWED_ORIGIN` to the exact production frontend origin. Do not use a wildcard origin with credentialed requests.
- Use HTTPS for the public API and set secure cookie attributes appropriate to the deployed frontend.
- Keep `.env`, SMTP credentials, internal API keys, Eureka credentials, database passwords, Redis credentials, private keys, certificates, and backup files out of Git.
- Rotate any credential that is accidentally committed or disclosed. Removing it from a later commit does not invalidate a leaked secret.

## Dependency and code scanning

- Keep the PostgreSQL JDBC driver at `42.7.15` or later. Spring Boot `4.0.10` manages `42.7.14`, which is affected by pgJDBC security advisories published on 2026-11-23; the parent POM overrides the managed version to the patched `42.7.15` release.

The repository includes:

- Maven CI with a Redis service for real Redis integration tests.
- Semgrep static analysis.
- Gitleaks secret scanning.
- CodeQL Java analysis.
- Dependabot version-update configuration.

After the corrected `.github/dependabot.yml` is merged into the repository default branch (`main`), it configures weekly version-update PRs targeting `development`. A copy on `development` alone does not activate the new configuration because Dependabot reads the file from the default branch. GitHub Dependabot security-update PRs target the default branch (`main`) when security updates are enabled. See the [GitHub Dependabot documentation](https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/customizing-dependabot-prs#targeting-pull-requests-against-a-non-default-branch).

A successful scanner run is not proof that the application has no vulnerabilities. Review findings, dependency alerts, configuration, and production network boundaries separately.

## Scope and limitations

This policy describes controls visible in the repository. It does not claim that production infrastructure has been configured or independently assessed. The repository does not include the production ingress/WAF, firewall rules, service mesh, secret manager, database hosting configuration, or a complete deployment manifest.

A source review or a successful CI run is not a penetration test. Live-system testing must be separately authorized and planned against a controlled environment.
