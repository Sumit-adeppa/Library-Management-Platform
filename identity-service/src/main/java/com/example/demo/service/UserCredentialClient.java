package com.example.demo.service;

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

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

@Component
public class UserCredentialClient {
    private final RestClient restClient;

    public UserCredentialClient(@LoadBalanced RestClient.Builder builder,
            @Value("${app.security.internal-api-key}") String internalApiKey) {
        if (internalApiKey == null || internalApiKey.length() < 32
                || internalApiKey.startsWith("replace_with_")) {
            throw new IllegalStateException("INTERNAL_SERVICE_API_KEY must be a non-placeholder value of at least 32 characters.");
        }
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(3));
        requestFactory.setReadTimeout(Duration.ofSeconds(10));

        this.restClient = builder.requestFactory(requestFactory)
                .baseUrl("http://user-service")
                .defaultHeader("X-Internal-Api-Key", internalApiKey).build();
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
