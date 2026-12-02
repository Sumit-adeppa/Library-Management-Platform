package com.example.demo.controller;

import com.example.demo.dto.RegisterRequest;
import com.example.demo.dto.VerifyEmailRequest;
import com.example.demo.service.UserService;
import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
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

    @Test
    void concurrentDuplicateRegistrationUsesIdentityLookupRegardlessOfPostgresConstraintName() {
        UserService service = mock(UserService.class);
        UserController controller = new UserController(service);
        doThrow(uniqueViolation("users_email_key"))
                .doThrow(uniqueViolation("users_username_key"))
                .when(service).register(any());
        when(service.registrationIdentityExists("member@example.com", "member-one")).thenReturn(true);
        when(service.registrationIdentityExists("another@example.com", "member")).thenReturn(true);

        var emailConflict = controller.register(
                new RegisterRequest("member-one", "member@example.com", "a-valid-password"));
        var usernameConflict = controller.register(
                new RegisterRequest("member", "another@example.com", "a-valid-password"));

        assertEquals(HttpStatus.ACCEPTED, emailConflict.getStatusCode());
        assertEquals(HttpStatus.ACCEPTED, usernameConflict.getStatusCode());
        assertEquals(emailConflict.getBody(), usernameConflict.getBody());
        assertTrue(emailConflict.getBody().message().contains("If the registration details are eligible"));
        verify(service).registrationIdentityExists("member@example.com", "member-one");
        verify(service).registrationIdentityExists("another@example.com", "member");
    }

    @Test
    void unrelatedUniqueConstraintFailureIsNotHiddenWhenSubmittedIdentityDoesNotExist() {
        UserService service = mock(UserService.class);
        UserController controller = new UserController(service);
        DataIntegrityViolationException failure = uniqueViolation("users_external_reference_key");
        when(service.registrationIdentityExists("member@example.com", "member")).thenReturn(false);
        doThrow(failure).when(service).register(any());

        assertSame(failure, assertThrows(DataIntegrityViolationException.class,
                () -> controller.register(
                        new RegisterRequest("member", "member@example.com", "a-valid-password"))));
        verify(service).registrationIdentityExists("member@example.com", "member");
    }

    @Test
    void nonUniqueDataIntegrityFailuresAreNotHiddenAsDuplicateRegistrations() {
        UserService service = mock(UserService.class);
        UserController controller = new UserController(service);
        DataIntegrityViolationException failure = new DataIntegrityViolationException(
                "foreign key failure", new SQLException("foreign key violation", "23503"));
        doThrow(failure).when(service).register(any());

        assertSame(failure, assertThrows(DataIntegrityViolationException.class,
                () -> controller.register(
                        new RegisterRequest("member", "member@example.com", "a-valid-password"))));
        verify(service, never()).registrationIdentityExists(anyString(), anyString());
    }

    private static DataIntegrityViolationException uniqueViolation(String constraintName) {
        SQLException sqlException = new SQLException(
                "duplicate key value violates unique constraint \"" + constraintName + "\"",
                "23505");
        return new DataIntegrityViolationException("duplicate registration key",
                new ConstraintViolationException("duplicate registration key", sqlException, constraintName));
    }
}
