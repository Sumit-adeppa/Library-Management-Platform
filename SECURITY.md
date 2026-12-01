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
- **Eureka** provides service discovery.
- **Redis** stores distributed login reservations/failure counters and Gateway source-address quotas.
- **PostgreSQL** stores User Service and Identity Service data in separate databases.

Controls present in the source include:

- RSA-signed RS256 access tokens with issuer and audience validation.
- Hashed refresh-token storage, rotation, and refresh-token family revocation on reuse.
- HTTP-only refresh cookies and double-submit CSRF checks for refresh/logout.
- BCrypt password hashing, generic registration responses for duplicate accounts, hashed OTP storage, OTP expiry, failed-attempt limits, and resend cooldowns.
- Internal User Service authentication using `X-Internal-Api-Key`.
- Canonical login-account resolution: email and username aliases map to the same internal user UUID before account-level login limiting.
- Atomic Redis login reservations and per-account failed-login counters.
- Gateway Redis quotas for public login, refresh, registration, verification, and resend endpoints.
- HTTP Basic authentication on the Eureka registry.
- Maven CI, Semgrep, Gitleaks, and CodeQL workflows.

## Required production deployment controls

The code controls above do not replace infrastructure security. Before exposing this application to real users, configure and verify the following.

### Network boundaries

- Expose only the HTTPS ingress or API Gateway to the public internet.
- Keep Identity Service, User Service, Eureka, Redis, and both PostgreSQL databases on private networks.
- Firewall service ports so clients cannot bypass the Gateway and its source-address rate limits by calling Identity Service or User Service directly.
- Restrict access to the Eureka dashboard and registry endpoints to service-network clients.

### Reverse proxies and client addresses

The Gateway rate limiter uses the **direct TCP peer address**. It intentionally ignores `X-Forwarded-For` and other forwarded headers because those headers are not trustworthy unless a specific proxy chain is established and enforced.

If the Gateway is behind a reverse proxy or load balancer, its direct peer address may be the proxy address. In that deployment, all users passing through the same proxy may share the same Gateway quota. Do not fix this by blindly trusting forwarded headers.

Instead, either:
- enforce client/IP request limits at the trusted ingress/WAF and ensure only that ingress can connect to the Gateway; or
- implement a trusted-proxy resolver that accepts forwarded addresses only from explicitly configured proxy addresses and validates the forwarding chain.

### Rate-limit capacity and availability

Default application limits are:

| Control | Default |
|---|---:|
| Failed login attempts per canonical account | 5 per 15 minutes |
| In-flight login reservations per account | 1 |
| Account identities tracked by Identity Service | 20,000 |
| Login reservation TTL | 120 seconds |
| Gateway global quota per direct client address | 120 per minute |
| Gateway login quota per direct client address | 10 per minute |
| Gateway refresh quota per direct client address | 30 per minute |
| Gateway registration quota per direct client address | 5 per minute |
| Gateway email-verification quota per direct client address | 10 per minute |
| Gateway resend-verification quota per direct client address | 3 per minute |

A request over a quota receives HTTP 429. If Redis is unavailable, protected login and Gateway requests fail closed with HTTP 503. When the Identity Service account registry reaches its configured capacity, new account identities receive HTTP 503 rather than creating unbounded Redis keys.

The 20,000-account cap bounds Redis key cardinality, but it is not a complete botnet or distributed-denial-of-service defense. Use upstream WAF/bot controls and global capacity monitoring. Tune the quotas for the actual user population and proxy topology.

### Redis

- Do not expose Redis on a public interface.
- Use authentication/ACLs and private networking in production.
- Configure `REDIS_PASSWORD` or the deployment's equivalent Redis authentication mechanism.
- Monitor memory, eviction, connection errors, and rate-limit capacity responses.
- The supplied `docker-compose.redis.yml` is for local development only. It binds to loopback and intentionally has no password.

### Eureka and service-to-service communication

- Configure unique, high-entropy `EUREKA_USERNAME` and `EUREKA_PASSWORD` values. The local example uses URL-safe hexadecimal credentials.
- The clients use `EUREKA_DEFAULT_ZONE` with embedded HTTP Basic credentials. Do not commit that URL when it contains real credentials.
- Use HTTPS for Eureka in production by enabling `EUREKA_TLS_ENABLED`, configuring its key store, using an HTTPS `EUREKA_DEFAULT_ZONE`, and ensuring clients trust the server certificate.
- Set `USER_SERVICE_BASE_URL` to a trusted HTTPS endpoint in production and configure the service JVM trust store for its certificate. The local default `http://user-service` is for a private development network only.
- The internal API key is shared by Identity Service and User Service. Store it in a secret manager, restrict network access to internal endpoints, and rotate it through a coordinated service deployment.

### JWT, cookies, CORS, and secrets

- Keep the RSA private key outside source control and restrict its filesystem/secret-manager access.
- Use a key pair of at least 2048 bits. The application validates the configured pair at startup.
- Set `JWT_REFRESH_COOKIE_SECURE=true` in HTTPS deployments.
- Set `APP_CORS_ALLOWED_ORIGIN` to the exact production frontend origin. Do not use a wildcard origin with credentialed requests.
- Use HTTPS for the public API and set secure cookie attributes appropriate to the deployed frontend.
- Keep `.env`, SMTP credentials, internal API keys, Eureka credentials, database passwords, Redis credentials, private keys, certificates, and backup files out of Git.
- Rotate any credential that is accidentally committed or disclosed. Removing it from a later commit does not invalidate a leaked secret.

## Dependency and code scanning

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
