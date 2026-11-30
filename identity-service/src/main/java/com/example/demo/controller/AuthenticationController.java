package com.example.demo.controller;

import com.example.demo.dto.AccessTokenResponse;
import com.example.demo.dto.LoginRequest;
import com.example.demo.service.AuthenticationService;
import com.example.demo.service.AuthenticationService.AuthenticatedSession;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import java.security.SecureRandom;

@RestController
@RequestMapping("/api/identity")
public class AuthenticationController {
    private static final String CSRF_COOKIE_NAME = "LIBRARY_CSRF_TOKEN";
    private static final String CSRF_HEADER_NAME = "X-CSRF-TOKEN";

    private final AuthenticationService authenticationService;
    private final String refreshCookieName;
    private final String refreshCookiePath;
    private final boolean cookieSecure;
    private final String cookieSameSite;
    private final String allowedOrigin;
    private final long refreshTtlSeconds;
    private final SecureRandom secureRandom = new SecureRandom();

    public AuthenticationController(AuthenticationService authenticationService,
            @Value("${app.jwt.refresh-cookie-name}") String refreshCookieName,
            @Value("${app.jwt.refresh-cookie-path}") String refreshCookiePath,
            @Value("${app.jwt.refresh-cookie-secure}") boolean cookieSecure,
            @Value("${app.jwt.refresh-cookie-same-site}") String cookieSameSite,
            @Value("${app.security.allowed-origin}") String allowedOrigin,
            @Value("${app.jwt.refresh-token-ttl-seconds}") long refreshTtlSeconds) {
        this.authenticationService = authenticationService;
        this.refreshCookieName = refreshCookieName;
        this.refreshCookiePath = refreshCookiePath;
        this.cookieSecure = cookieSecure;
        this.cookieSameSite = cookieSameSite;
        this.allowedOrigin = allowedOrigin;
        this.refreshTtlSeconds = refreshTtlSeconds;
    }

    @PostMapping("/login")
    public ResponseEntity<AccessTokenResponse> login(
            @Valid @RequestBody LoginRequest body, HttpServletRequest request) {
        requireAllowedOriginIfPresent(request);
        AuthenticatedSession session = authenticationService.login(body, request.getRemoteAddr());
        return tokenResponse(session);
    }

    @PostMapping("/refresh")
    public ResponseEntity<AccessTokenResponse> refresh(HttpServletRequest request) {
        requireAllowedOriginIfPresent(request);
        requireCsrf(request);
        String token = cookieValue(request, refreshCookieName)
                .orElseThrow(this::invalidRefresh);
        return tokenResponse(authenticationService.refresh(token));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request) {
        requireAllowedOriginIfPresent(request);
        requireCsrf(request);
        authenticationService.logout(cookieValue(request, refreshCookieName).orElse(null));
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, refreshCookie("", Duration.ZERO).httpOnly(true).build().toString())
                .header(HttpHeaders.SET_COOKIE, csrfCookie("", Duration.ZERO).toString())
                .build();
    }

    private ResponseEntity<AccessTokenResponse> tokenResponse(AuthenticatedSession session) {
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE,
                        refreshCookie(session.refreshToken(), Duration.ofSeconds(refreshTtlSeconds))
                                .httpOnly(true).build().toString())
                .header(HttpHeaders.SET_COOKIE,
                        csrfCookie(randomCsrfToken(), Duration.ofSeconds(refreshTtlSeconds)).toString())
                .body(session.accessToken());
    }

    private ResponseCookie.ResponseCookieBuilder refreshCookie(String value, Duration maxAge) {
        return ResponseCookie.from(refreshCookieName, value)
                .secure(cookieSecure).path(refreshCookiePath)
                .sameSite(cookieSameSite).maxAge(maxAge);
    }

    private ResponseCookie csrfCookie(String value, Duration maxAge) {
        // Path=/ lets the SPA read the CSRF value and echo it in the header.
        return ResponseCookie.from(CSRF_COOKIE_NAME, value)
                .httpOnly(false).secure(cookieSecure).path("/")
                .sameSite(cookieSameSite).maxAge(maxAge).build();
    }

    /**
     * Browser requests include Origin and must match the configured frontend origin.
     * Non-browser API clients such as Postman may omit Origin. Refresh and logout
     * still require the double-submit CSRF cookie/header pair. A supplied but
     * untrusted Origin is always rejected.
     */
    private void requireAllowedOriginIfPresent(HttpServletRequest request) {
        String origin = request.getHeader(HttpHeaders.ORIGIN);
        if (origin != null && !isAllowedOrigin(origin)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Request origin is not allowed.");
        }
    }


    private boolean isAllowedOrigin(String origin) {
        return origin != null && MessageDigest.isEqual(
                allowedOrigin.getBytes(StandardCharsets.UTF_8),
                origin.getBytes(StandardCharsets.UTF_8));
    }

    private void requireCsrf(HttpServletRequest request) {
        String cookie = cookieValue(request, CSRF_COOKIE_NAME).orElse(null);
        String header = request.getHeader(CSRF_HEADER_NAME);
        if (cookie == null || header == null || !MessageDigest.isEqual(
                cookie.getBytes(StandardCharsets.UTF_8),
                header.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "CSRF validation failed.");
        }
    }

    private Optional<String> cookieValue(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return Optional.empty();
        return Arrays.stream(cookies).filter(cookie -> name.equals(cookie.getName()))
                .map(Cookie::getValue).findFirst();
    }

    private String randomCsrfToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private ResponseStatusException invalidRefresh() {
        return new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Refresh session is invalid. Please sign in again.");
    }
}
