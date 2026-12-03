package com.example.demo.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserCredentialClientBuilderSelectionTest {

    @Mock
    private RestClient.Builder loadBalancedBuilder;

    @Mock
    private RestClient.Builder directBuilder;

    @Mock
    private RestClient restClient;

    @BeforeEach
    void configureBuilders() {
        lenient().when(loadBalancedBuilder.requestFactory(any(ClientHttpRequestFactory.class)))
                .thenReturn(loadBalancedBuilder);
        lenient().when(loadBalancedBuilder.baseUrl(anyString())).thenReturn(loadBalancedBuilder);
        lenient().when(loadBalancedBuilder.defaultHeader(anyString(), anyString())).thenReturn(loadBalancedBuilder);
        lenient().when(loadBalancedBuilder.build()).thenReturn(restClient);

        lenient().when(directBuilder.requestFactory(any(ClientHttpRequestFactory.class)))
                .thenReturn(directBuilder);
        lenient().when(directBuilder.baseUrl(anyString())).thenReturn(directBuilder);
        lenient().when(directBuilder.defaultHeader(anyString(), anyString())).thenReturn(directBuilder);
        lenient().when(directBuilder.build()).thenReturn(restClient);
    }

    @Test
    void requiresAnExplicitSupportedApplicationEnvironment() {
        assertEquals("development", UserCredentialClient.validateEnvironment(" DEVELOPMENT "));
        assertEquals("production", UserCredentialClient.validateEnvironment("Production"));
        assertThrows(IllegalStateException.class,
                () -> UserCredentialClient.validateEnvironment(null));
        assertThrows(IllegalStateException.class,
                () -> UserCredentialClient.validateEnvironment("UNSET"));
        assertThrows(IllegalStateException.class,
                () -> UserCredentialClient.validateEnvironment("staging"));
    }

    @Test
    void usesLoadBalancerForLocalEurekaServiceId() {
        new UserCredentialClient(
                loadBalancedBuilder,
                directBuilder,
                "test-internal-api-key-that-is-at-least-32-characters",
                "http://user-service", false, "development");

        verify(loadBalancedBuilder).baseUrl("http://user-service");
        verifyNoInteractions(directBuilder);
        assertTrue(UserCredentialClient.isEurekaServiceId("http://user-service"));
    }

    @Test
    void usesDirectClientForExplicitHttpsEndpoint() {
        new UserCredentialClient(
                loadBalancedBuilder,
                directBuilder,
                "test-internal-api-key-that-is-at-least-32-characters",
                "https://users.internal.example", true, "production");

        verify(directBuilder).baseUrl("https://users.internal.example");
        verifyNoInteractions(loadBalancedBuilder);
        assertFalse(UserCredentialClient.isEurekaServiceId("https://users.internal.example"));
    }

    @Test
    void rejectsPlainHttpWhenProductionRequiresTls() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> new UserCredentialClient(
                        loadBalancedBuilder,
                        directBuilder,
                        "test-internal-api-key-that-is-at-least-32-characters",
                        "http://users.internal.example:8443",
                        false,
                        "production"));
    }

    @Test
    void usesDirectClientForExplicitHttpHostnameAndPort() {
        new UserCredentialClient(
                loadBalancedBuilder,
                directBuilder,
                "test-internal-api-key-that-is-at-least-32-characters",
                "http://users.internal.example:8443", false, "development");

        verify(directBuilder).baseUrl("http://users.internal.example:8443");
        verifyNoInteractions(loadBalancedBuilder);
    }
}
