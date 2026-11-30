package com.example.demo.service;

import com.example.demo.dto.AccessTokenResponse;
import com.example.demo.dto.CredentialPrincipalResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class JwtTokenService {
    private final JwtEncoder jwtEncoder;
    private final String issuer;
    private final String audience;
    private final String keyId;
    private final long accessTokenTtlSeconds;

    public JwtTokenService(JwtEncoder jwtEncoder,
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.audience}") String audience,
            @Value("${app.jwt.key-id}") String keyId,
            @Value("${app.jwt.access-token-ttl-seconds:300}") long accessTokenTtlSeconds) {
        this.jwtEncoder = jwtEncoder;
        this.issuer = validateIssuer(issuer);
        if (audience == null || audience.isBlank()) {
            throw new IllegalArgumentException("JWT_AUDIENCE must not be blank.");
        }
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("JWT_KEY_ID must not be blank.");
        }
        this.audience = audience.trim();
        this.keyId = keyId.trim();
        if (accessTokenTtlSeconds < 60 || accessTokenTtlSeconds > 900) {
            throw new IllegalArgumentException("JWT_ACCESS_TOKEN_TTL_SECONDS must be between 60 and 900 seconds.");
        }
        this.accessTokenTtlSeconds = accessTokenTtlSeconds;
    }

    private String validateIssuer(String value) {
        if (value == null || value.isBlank()) {
            throw invalidIssuer("The value is missing or blank.");
        }

        String normalized = removeMatchingQuotes(value.trim());
        if (normalized.contains("](") || (normalized.startsWith("[") && normalized.endsWith(")"))) {
            throw invalidIssuer("Do not use Markdown link syntax. The value must be a plain URL.");
        }

        try {
            URI uri = URI.create(normalized);
            String scheme = uri.getScheme();
            if (!uri.isAbsolute() || uri.getHost() == null
                    || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                    || uri.getUserInfo() != null) {
                throw invalidIssuer("The value must be an absolute HTTP or HTTPS URL without user information.");
            }
            return uri.toString();
        } catch (IllegalArgumentException exception) {
            if (exception.getMessage() != null && exception.getMessage().startsWith("Invalid JWT_ISSUER.")) {
                throw exception;
            }
            throw invalidIssuer("The configured value is not a valid absolute HTTP or HTTPS URL.");
        }
    }

    private String removeMatchingQuotes(String value) {
        if (value.length() >= 2) {
            char first = value.charAt(0);
            char last = value.charAt(value.length() - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                return value.substring(1, value.length() - 1).trim();
            }
        }
        return value;
    }

    private IllegalArgumentException invalidIssuer(String reason) {
        return new IllegalArgumentException(
                "Invalid JWT_ISSUER. " + reason
                        + " Set JWT_ISSUER=http://localhost:8081 as plain text. "
                        + "If your .env already contains that exact value, remove any JWT_ISSUER override "
                        + "from IntelliJ Run/Debug Configuration > Environment variables and check "
                        + "Windows user/system environment variables. Restart the IDE and service."
        );
    }

    public AccessTokenResponse issue(CredentialPrincipalResponse principal) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(principal.userId().toString())
                .audience(List.of(audience))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(accessTokenTtlSeconds))
                .id(UUID.randomUUID().toString())
                .claim("roles", principal.authorities())
                .build();
        JwsHeader headers = JwsHeader.with(SignatureAlgorithm.RS256).keyId(keyId).build();
        String token = jwtEncoder.encode(JwtEncoderParameters.from(headers, claims)).getTokenValue();
        return new AccessTokenResponse(token, "Bearer", accessTokenTtlSeconds,
                principal.userId(), principal.authorities());
    }
}
