package com.example.demo.service;

import com.example.demo.dto.CredentialPrincipalResponse;
import com.example.demo.dto.UserProfileResponse;
import com.example.demo.entity.User;

import java.util.Optional;
import java.util.UUID;

public interface UserService {
    void register(User user);
    boolean registrationIdentityExists(String email, String username);
    void verifyEmail(String email, String otp);
    void resendVerification(String email);
    Optional<UUID> resolveLoginAccountId(String identifier);
    Optional<CredentialPrincipalResponse> verifyCredentials(String identifier, String password);
    Optional<CredentialPrincipalResponse> findPrincipal(UUID userId);
    Optional<UserProfileResponse> getProfile(UUID userId);
}
