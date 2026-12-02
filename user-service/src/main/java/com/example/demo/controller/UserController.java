package com.example.demo.controller;

import com.example.demo.dto.ApiResponse;
import com.example.demo.dto.RegisterRequest;
import com.example.demo.dto.ResendVerificationRequest;
import com.example.demo.dto.UserProfileResponse;
import com.example.demo.dto.VerifyEmailRequest;
import com.example.demo.entity.User;
import com.example.demo.service.UserService;
import jakarta.validation.Valid;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.sql.SQLException;
import java.util.UUID;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @PostMapping("/register")
    public ResponseEntity<ApiResponse> register(@Valid @RequestBody RegisterRequest request) {
        User user = new User();
        user.setUsername(request.username());
        user.setEmail(request.email());
        user.setPassword(request.password());
        try {
            userService.register(user);
        } catch (DataIntegrityViolationException exception) {
            // PostgreSQL constraint names differ between fresh and pre-existing
            // schemas. Use SQLSTATE and the submitted identities, not a name.
            if (!isPostgresUniqueViolation(exception)
                    || !userService.registrationIdentityExists(request.email(), request.username())) {
                throw exception;
            }
        }
        return ResponseEntity.accepted()
                .body(new ApiResponse("If the registration details are eligible, verification instructions will be sent."));
    }

    private static boolean isPostgresUniqueViolation(Throwable failure) {
        for (Throwable cause = failure; cause != null && cause != cause.getCause(); cause = cause.getCause()) {
            if (cause instanceof SQLException sqlException
                    && "23505".equals(sqlException.getSQLState())) {
                return true;
            }
            if (cause instanceof ConstraintViolationException violation
                    && violation.getSQLException() != null
                    && "23505".equals(violation.getSQLException().getSQLState())) {
                return true;
            }
        }
        return false;
    }

    @PostMapping("/verify")
    public ResponseEntity<ApiResponse> verify(@Valid @RequestBody VerifyEmailRequest request) {
        // Do not reveal whether an address has a pending verification record.
        // The service still updates failure counters and enforces OTP expiry.
        try {
            userService.verifyEmail(request.email(), request.code());
        } catch (ResponseStatusException exception) {
            int status = exception.getStatusCode().value();
            if (status != HttpStatus.BAD_REQUEST.value()
                    && status != HttpStatus.TOO_MANY_REQUESTS.value()) {
                throw exception;
            }
        }
        return ResponseEntity.accepted().body(new ApiResponse(
                "If the verification details are valid, the account verification has been processed."));
    }

    @PostMapping("/resend-verification")
    public ResponseEntity<ApiResponse> resendVerification(@Valid @RequestBody ResendVerificationRequest request) {
        userService.resendVerification(request.email());
        return ResponseEntity.accepted()
                .body(new ApiResponse("A new verification code has been sent when the account is eligible."));
    }

    @GetMapping("/me")
    @PreAuthorize("hasAnyRole('ADMIN', 'LIBRARIAN', 'MEMBER')")
    public ResponseEntity<UserProfileResponse> currentUser(@AuthenticationPrincipal Jwt jwt) {
        UUID userId;
        try {
            userId = UUID.fromString(jwt.getSubject());
        } catch (IllegalArgumentException | NullPointerException exception) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        return userService.getProfile(userId)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND).build());
    }
}
