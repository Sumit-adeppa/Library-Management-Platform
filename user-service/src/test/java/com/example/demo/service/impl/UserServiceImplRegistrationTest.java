package com.example.demo.service.impl;

import com.example.demo.entity.User;
import com.example.demo.repository.OTPRepository;
import com.example.demo.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.Mockito.*;

class UserServiceImplRegistrationTest {
    private UserRepository users;
    private OTPRepository otps;
    private PasswordEncoder passwords;
    private JavaMailSender mail;
    private UserServiceImpl service;

    @BeforeEach
    void setUp() {
        users = mock(UserRepository.class);
        otps = mock(OTPRepository.class);
        passwords = mock(PasswordEncoder.class);
        mail = mock(JavaMailSender.class);
        service = new UserServiceImpl(users, otps, passwords, mail);
    }

    @Test
    void duplicateEmailReturnsWithoutCreatingAccountOrSendingMail() {
        when(users.existsByEmailIgnoreCase("member@example.com")).thenReturn(true);
        User user = new User("member", "Member@Example.com", "a-valid-password", null);

        assertDoesNotThrow(() -> service.register(user));

        verify(users).existsByEmailIgnoreCase("member@example.com");
        verify(users, never()).saveAndFlush(any(User.class));
        verifyNoInteractions(otps, mail);
    }

    @Test
    void duplicateUsernameReturnsWithoutCreatingAccountOrSendingMail() {
        when(users.existsByEmailIgnoreCase("new@example.com")).thenReturn(false);
        when(users.existsByUsernameIgnoreCase("member")).thenReturn(true);
        User user = new User("Member", "new@example.com", "a-valid-password", null);

        assertDoesNotThrow(() -> service.register(user));

        verify(users).existsByUsernameIgnoreCase("member");
        verify(users, never()).saveAndFlush(any(User.class));
        verifyNoInteractions(otps, mail);
    }
}
