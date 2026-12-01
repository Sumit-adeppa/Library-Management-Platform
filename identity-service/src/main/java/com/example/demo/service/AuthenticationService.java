package com.example.demo.service;

import com.example.demo.dto.AccessTokenResponse;
import com.example.demo.dto.CredentialPrincipalResponse;
import com.example.demo.dto.LoginRequest;
import com.example.demo.service.RefreshTokenSessionService.InspectionStatus;
import com.example.demo.service.RefreshTokenSessionService.RefreshTokenGrant;
import com.example.demo.service.RefreshTokenSessionService.RefreshTokenInspection;
import com.example.demo.service.RefreshTokenSessionService.RotationResult;
import com.example.demo.service.RefreshTokenSessionService.RotationStatus;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;

@Service
public class AuthenticationService {
    private final UserCredentialClient credentials;
    private final JwtTokenService jwtTokens;
    private final RefreshTokenSessionService sessions;
    private final LoginRateLimiter rateLimiter;

    public AuthenticationService(UserCredentialClient credentials, JwtTokenService jwtTokens,
            RefreshTokenSessionService sessions, LoginRateLimiter rateLimiter) {
        this.credentials = credentials;
        this.jwtTokens = jwtTokens;
        this.sessions = sessions;
        this.rateLimiter = rateLimiter;
    }

    public AuthenticatedSession login(LoginRequest request) {
        LoginRateLimiter.Reservation reservation;
        try {
            Optional<java.util.UUID> accountId = credentials.resolveLoginAccountId(request.identifier());
            reservation = accountId
                    .map(id -> rateLimiter.reserveAccount(id.toString()))
                    .orElseGet(() -> rateLimiter.reserveUnknownIdentifier(request.identifier()));
        } catch (RestClientException exception) {
            throw unavailable();
        }

        Optional<CredentialPrincipalResponse> principal;
        try {
            principal = credentials.verifyCredentials(request.identifier(), request.password());
        } catch (RestClientException exception) {
            rateLimiter.complete(reservation, LoginRateLimiter.Outcome.ABANDON);
            throw unavailable();
        }

        if (principal.isEmpty()) {
            rateLimiter.complete(reservation, LoginRateLimiter.Outcome.FAILURE);
            throw invalidCredentials();
        }

        // Only a matching, unexpired reservation can finalize the login result.
        rateLimiter.complete(reservation, LoginRateLimiter.Outcome.SUCCESS);
        RefreshTokenGrant refresh = sessions.create(principal.get().userId());
        return new AuthenticatedSession(jwtTokens.issue(principal.get()), refresh.rawToken());
    }

    public AuthenticatedSession refresh(String rawRefreshToken) {
        RefreshTokenInspection inspection = sessions.inspect(rawRefreshToken);
        if (inspection.status() == InspectionStatus.REUSED || inspection.status() == InspectionStatus.EXPIRED) {
            sessions.revokeFamily(inspection.familyId());
            throw invalidRefresh();
        }
        if (inspection.status() != InspectionStatus.ACTIVE) throw invalidRefresh();

        Optional<CredentialPrincipalResponse> principal;
        try {
            principal = credentials.findPrincipal(inspection.userId());
        } catch (RestClientException exception) {
            // Keep the old refresh token usable if the user authority cannot be checked.
            throw unavailable();
        }
        if (principal.isEmpty()) {
            sessions.revokeFamily(inspection.familyId());
            throw invalidRefresh();
        }

        RotationResult rotation = sessions.rotate(rawRefreshToken);
        if (rotation.status() != RotationStatus.ROTATED) throw invalidRefresh();
        return new AuthenticatedSession(jwtTokens.issue(principal.get()), rotation.nextRawToken());
    }

    public void logout(String rawRefreshToken) {
        sessions.revoke(rawRefreshToken);
    }

    private ResponseStatusException invalidCredentials() {
        return new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid username/email or password.");
    }

    private ResponseStatusException invalidRefresh() {
        return new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Refresh session is invalid. Please sign in again.");
    }

    private ResponseStatusException unavailable() {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Authentication service is temporarily unavailable.");
    }

    public record AuthenticatedSession(AccessTokenResponse accessToken, String refreshToken) {}
}
