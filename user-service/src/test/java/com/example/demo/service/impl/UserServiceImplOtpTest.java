package com.example.demo.service.impl;

import com.example.demo.entity.OTP;
import com.example.demo.entity.User;
import com.example.demo.enums.Role;
import com.example.demo.repository.OTPRepository;
import com.example.demo.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.List;
import org.springframework.data.domain.PageImpl;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import org.mockito.InOrder;

class UserServiceImplOtpTest {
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
    void invalidOtpIncrementsFailedAttemptCount() {
        User user = new User("member", "member@example.com", "encoded", Role.MEMBER);
        OTP otp = new OTP();
        otp.setEmail("member@example.com");
        otp.setCode("encoded-otp");
        otp.setExpiresAt(LocalDateTime.now(ZoneOffset.UTC).plusMinutes(5));
        otp.setFailedAttempts(0);
        when(users.findByEmailForUpdate("member@example.com")).thenReturn(Optional.of(user));
        when(otps.findByEmailForUpdate("member@example.com")).thenReturn(Optional.of(otp));
        when(passwords.matches("000000", "encoded-otp")).thenReturn(false);

        ResponseStatusException exception = assertThrows(ResponseStatusException.class,
                () -> service.verifyEmail("member@example.com", "000000"));

        assertEquals(400, exception.getStatusCode().value());
        assertEquals(1, otp.getFailedAttempts());
        verify(otps).save(otp);
    }

    @Test
    void expiredOtpIsDeletedAndRejected() {
        User user = new User("member", "member@example.com", "encoded", Role.MEMBER);
        OTP otp = new OTP();
        otp.setEmail("member@example.com");
        otp.setCode("encoded-otp");
        otp.setExpiresAt(LocalDateTime.now(ZoneOffset.UTC).minusMinutes(1));
        when(users.findByEmailForUpdate("member@example.com")).thenReturn(Optional.of(user));
        when(otps.findByEmailForUpdate("member@example.com")).thenReturn(Optional.of(otp));

        ResponseStatusException exception = assertThrows(ResponseStatusException.class,
                () -> service.verifyEmail("member@example.com", "123456"));

        assertEquals(400, exception.getStatusCode().value());
        verify(otps).delete(otp);
        verify(passwords, never()).matches(anyString(), anyString());
    }

    @Test
    void cleanupDeletesAbandonedUnverifiedAccountsInABoundedBatch() {
        User stale = new User("stale", "stale@example.com", "encoded", Role.MEMBER);
        stale.setEnabled(false);
        when(users.findStaleUnverifiedForCleanup(any(), any()))
                .thenReturn(new PageImpl<>(List.of(stale)));

        service.cleanupExpiredOtps();

        InOrder lockOrder = inOrder(users, otps);
        lockOrder.verify(users).findStaleUnverifiedForCleanup(any(), any());
        lockOrder.verify(otps).deleteByEmailIn(List.of("stale@example.com"));
        lockOrder.verify(users).deleteAll(List.of(stale));
        lockOrder.verify(otps).deleteExpired(any());
    }

    @Test
    void resendWithinCooldownDoesNotSendAnotherEmail() {
        User user = new User("member", "member@example.com", "encoded", Role.MEMBER);
        OTP otp = new OTP();
        otp.setEmail("member@example.com");
        otp.setSentAt(LocalDateTime.now(ZoneOffset.UTC).minusSeconds(10));
        when(users.findByEmailForUpdate("member@example.com")).thenReturn(Optional.of(user));
        when(otps.findByEmailForUpdate("member@example.com")).thenReturn(Optional.of(otp));

        assertDoesNotThrow(() -> service.resendVerification("member@example.com"));

        verify(otps, never()).delete(any(OTP.class));
        verify(otps, never()).saveAndFlush(any(OTP.class));
        verifyNoInteractions(mail);
    }
}
