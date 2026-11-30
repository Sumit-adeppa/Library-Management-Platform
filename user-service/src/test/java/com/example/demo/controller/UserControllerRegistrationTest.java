package com.example.demo.controller;

import com.example.demo.dto.RegisterRequest;
import com.example.demo.service.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.*;

class UserControllerRegistrationTest {
    @Test
    void registrationReturnsGenericAcceptedResponse() {
        UserService service = mock(UserService.class);
        UserController controller = new UserController(service);

        var response = controller.register(
                new RegisterRequest("member", "member@example.com", "a-valid-password"));

        assertEquals(HttpStatus.ACCEPTED, response.getStatusCode());
        assertTrue(response.getBody().message().contains("If the registration details are eligible"));
        verify(service).register(any());
    }
}
