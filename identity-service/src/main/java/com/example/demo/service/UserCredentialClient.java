package com.example.demo.service;

import com.example.demo.dto.AccountIdentityRequest;
import com.example.demo.dto.AccountIdentityResponse;
import com.example.demo.dto.CredentialPrincipalResponse;
import com.example.demo.dto.CredentialVerificationRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.client.loadbalancer.LoadBalanced;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.net.URI;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

@Component
public class UserCredentialClient {
    private final RestClient restClient;

    public UserCredentialClient(
            @LoadBalanced RestClient.Builder loadBalancedBuilder,
            RestClient.Builder directBuilder,
            @Value("${app.security.internal-api-key}") String internalApiKey,
            @Value("${app.security.user-service-base-url:http://user-service}") String userServiceBaseUrl,
            @Value("${app.security.require-user-service-https:false}") boolean requireUserServiceHttps,
            @Value("${app.environment:UNSET}") String environment) {
        if (internalApiKey == null || internalApiKey.length() < 32
                || internalApiKey.startsWith("replace_with_")) {
            throw new IllegalStateException("INTERNAL_SERVICE_API_KEY must be a non-placeholder value of at least 32 characters.");
        }
        String normalizedEnvironment = validateEnvironment(environment);
        URI targetUri = URI.create(userServiceBaseUrl);
        boolean production = "production".equals(normalizedEnvironment);
        if ((requireUserServiceHttps || production)
                && !"https".equalsIgnoreCase(targetUri.getScheme())) {
            throw new IllegalStateException(
                    "USER_SERVICE_BASE_URL must use HTTPS when production transport security is required.");
        }

        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(3));
        requestFactory.setReadTimeout(Duration.ofSeconds(10));

        RestClient.Builder selectedBuilder = isEurekaServiceId(userServiceBaseUrl)
                ? loadBalancedBuilder
                : directBuilder;

        this.restClient = selectedBuilder.requestFactory(requestFactory)
                .baseUrl(userServiceBaseUrl)
                .defaultHeader("X-Internal-Api-Key", internalApiKey).build();
    }

    static String validateEnvironment(String environment) {
        if (environment == null) {
            throw new IllegalStateException("APP_ENV must be explicitly set to development or production.");
        }
        String normalized = environment.trim().toLowerCase(java.util.Locale.ROOT);
        if (!"development".equals(normalized) && !"production".equals(normalized)) {
            throw new IllegalStateException("APP_ENV must be explicitly set to development or production.");
        }
        return normalized;
    }

    /**
     * Only the local Eureka service URI uses Spring Cloud load balancing.
     * Explicit hostnames and HTTPS URLs are dialed directly, with normal JVM
     * TLS certificate and hostname validation.
     */
    static boolean isEurekaServiceId(String baseUrl) {
        URI uri = URI.create(baseUrl);
        return "http".equalsIgnoreCase(uri.getScheme())
                && "user-service".equalsIgnoreCase(uri.getHost())
                && uri.getUserInfo() == null
                && (uri.getPort() == -1 || uri.getPort() == 80);

    }

    public Optional<UUID> resolveLoginAccountId(String identifier) {
        try {
            AccountIdentityResponse response = restClient.post()
                    .uri("/internal/authentication/resolve")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(new AccountIdentityRequest(identifier))
                    .retrieve().body(AccountIdentityResponse.class);
            return Optional.ofNullable(response).map(AccountIdentityResponse::accountId);
        } catch (HttpClientErrorException.NotFound exception) {
            return Optional.empty();
        }
    }

    public Optional<CredentialPrincipalResponse> verifyCredentials(String identifier, String password) {
        try {
            var response = restClient.post().uri("/internal/authentication/verify")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(new CredentialVerificationRequest(identifier, password))
                    .retrieve().body(CredentialPrincipalResponse.class);
            return Optional.ofNullable(response);
        } catch (HttpClientErrorException.Unauthorized exception) {
            return Optional.empty();
        }
    }

    public Optional<CredentialPrincipalResponse> findPrincipal(UUID userId) {
        try {
            var response = restClient.get()
                    .uri("/internal/authentication/principal/{userId}", userId)
                    .retrieve().body(CredentialPrincipalResponse.class);
            return Optional.ofNullable(response);
        } catch (HttpClientErrorException.Unauthorized | HttpClientErrorException.NotFound exception) {
            return Optional.empty();
        } catch (RestClientException exception) {
            throw exception;
        }
    }
}
