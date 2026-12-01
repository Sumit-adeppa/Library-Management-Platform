package com.example.demo.controller;

import com.example.demo.dto.AccountIdentityRequest;
import com.example.demo.dto.AccountIdentityResponse;
import com.example.demo.dto.CredentialPrincipalResponse;
import com.example.demo.dto.CredentialVerificationRequest;
import com.example.demo.service.UserService;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;

@RestController
@RequestMapping("/internal/authentication")
public class InternalAuthenticationController {
    private static final String API_KEY_HEADER = "X-Internal-Api-Key";
    private static final int MIN_API_KEY_LENGTH = 32;

    private final UserService userService;
    private final String configuredApiKey;

    public InternalAuthenticationController(
            UserService userService,
            @Value("${app.internal-auth.api-key}") String configuredApiKey) {
        String normalizedApiKey = configuredApiKey == null ? "" : configuredApiKey.trim();
        if (normalizedApiKey.length() < MIN_API_KEY_LENGTH
                || normalizedApiKey.startsWith("replace_with_")) {
            throw new IllegalStateException(
                    "INTERNAL_SERVICE_API_KEY must be a configured, non-placeholder value of at least 32 characters.");
        }
        this.userService = userService;
        this.configuredApiKey = normalizedApiKey;
    }

    @PostMapping("/resolve")
    public ResponseEntity<AccountIdentityResponse> resolve(
            @RequestHeader(value = API_KEY_HEADER, required = false) String suppliedApiKey,
            @Valid @RequestBody AccountIdentityRequest request) {
        requireValidApiKey(suppliedApiKey);
        return userService.resolveLoginAccountId(request.identifier())
                .map(id -> ResponseEntity.ok(new AccountIdentityResponse(id)))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PostMapping("/verify")
    public ResponseEntity<CredentialPrincipalResponse> verify(
            @RequestHeader(value = API_KEY_HEADER, required = false) String suppliedApiKey,
            @Valid @RequestBody CredentialVerificationRequest request) {
        requireValidApiKey(suppliedApiKey);
        return userService.verifyCredentials(request.identifier(), request.password())
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).build());
    }

    @GetMapping("/principal/{userId}")
    public ResponseEntity<CredentialPrincipalResponse> findPrincipal(
            @RequestHeader(value = API_KEY_HEADER, required = false) String suppliedApiKey,
            @PathVariable UUID userId) {
        requireValidApiKey(suppliedApiKey);
        return userService.findPrincipal(userId)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).build());
    }

    private void requireValidApiKey(String suppliedApiKey) {
        if (suppliedApiKey == null || suppliedApiKey.isBlank()
                || !MessageDigest.isEqual(
                        configuredApiKey.getBytes(StandardCharsets.UTF_8),
                        suppliedApiKey.trim().getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Service authentication failed.");
        }
    }
}
