package com.example.demo.exception;

import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;

import static org.junit.jupiter.api.Assertions.assertEquals;

class GlobalExceptionHandlerTest {
    @Test
    void databaseIntegrityFailureIsNotReportedAsSuccessfulAcceptance() {
        GlobalExceptionHandler handler = new GlobalExceptionHandler();

        var response = handler.handleDataIntegrityViolation(
                new DataIntegrityViolationException("constraint violation"));

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.getStatusCode());
        assertEquals("The request could not be completed.", response.getBody().message());
    }
}
