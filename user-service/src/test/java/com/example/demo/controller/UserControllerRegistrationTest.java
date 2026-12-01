package com.example.demo.controller;

import com.example.demo.dto.RegisterRequest;
import com.example.demo.dto.VerifyEmailRequest;
import com.example.demo.service.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.*;

class UserControllerRegistrationTest {
    @Test
    void verificationReturnsSameGenericResponseForUnknownAndExhaustedAccounts() {
        UserService service = mock(UserService.class);
        UserController controller = new UserController(service);
        doThrow(new ResponseStatusException(HttpStatus.BAD_REQUEST, "The verification code is invalid or expired."))
                .when(service).verifyEmail("unknown@example.com", "000000");
        doThrow(new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Too many verification attempts."))
                .when(service).verifyEmail("member@example.com", "000000");

        var unknown = controller.verify(new VerifyEmailRequest("unknown@example.com", "000000"));
        var exhausted = controller.verify(new VerifyEmailRequest("member@example.com", "000000"));
        var verified = controller.verify(new VerifyEmailRequest("verified@example.com", "123456"));

        assertEquals(HttpStatus.ACCEPTED, unknown.getStatusCode());
        assertEquals(HttpStatus.ACCEPTED, exhausted.getStatusCode());
        assertEquals(HttpStatus.ACCEPTED, verified.getStatusCode());
        assertEquals(unknown.getBody(), exhausted.getBody());
        assertEquals(unknown.getBody(), verified.getBody());
    }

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
