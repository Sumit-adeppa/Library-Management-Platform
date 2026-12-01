package com.example.demo.service.impl;

import com.example.demo.entity.User;
import com.example.demo.enums.Role;
import com.example.demo.repository.OTPRepository;
import com.example.demo.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UserServiceLoginIdentityTest {
    private UserRepository users;
    private UserServiceImpl service;

    @BeforeEach
    void setUp() {
        users = mock(UserRepository.class);
        service = new UserServiceImpl(
                users,
                mock(OTPRepository.class),
                mock(PasswordEncoder.class),
                mock(JavaMailSender.class));
    }

    @Test
    void emailAndUsernameResolveToTheSameCanonicalAccountId() {
        UUID accountId = UUID.randomUUID();
        User account = new User("member", "member@example.com", "encoded", Role.MEMBER);
        account.setId(accountId);

        when(users.findByEmailIgnoreCase("member@example.com")).thenReturn(Optional.of(account));
        when(users.findByEmailIgnoreCase("member")).thenReturn(Optional.empty());
        when(users.findByUsernameIgnoreCase("member")).thenReturn(Optional.of(account));

        UUID emailId = service.resolveLoginAccountId(" MEMBER@EXAMPLE.COM ").orElseThrow();
        UUID usernameId = service.resolveLoginAccountId("Member").orElseThrow();

        assertEquals(accountId, emailId);
        assertEquals(emailId, usernameId);
    }

    @Test
    void unknownIdentifierHasNoCanonicalAccountId() {
        when(users.findByEmailIgnoreCase("unknown@example.com")).thenReturn(Optional.empty());
        when(users.findByUsernameIgnoreCase("unknown@example.com")).thenReturn(Optional.empty());

        assertTrue(service.resolveLoginAccountId("unknown@example.com").isEmpty());
    }

    @Test
    void blankIdentifierDoesNotQueryTheRepository() {
        assertTrue(service.resolveLoginAccountId("  ").isEmpty());
    }
}
