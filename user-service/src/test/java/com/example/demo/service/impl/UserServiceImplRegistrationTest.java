package com.example.demo.service.impl;

import com.example.demo.entity.OTP;
import com.example.demo.entity.User;
import com.example.demo.repository.OTPRepository;
import com.example.demo.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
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
    void registrationIdentityLookupNormalizesBothSubmittedValues() {
        when(users.existsByEmailIgnoreCase("member@example.com")).thenReturn(false);
        when(users.existsByUsernameIgnoreCase("member")).thenReturn(true);

        assertTrue(service.registrationIdentityExists(" Member@Example.com ", " Member "));

        verify(users).existsByEmailIgnoreCase("member@example.com");
        verify(users).existsByUsernameIgnoreCase("member");
    }


    @Test
    void registrationKeepsGenericOutcomeWhenVerificationEmailDeliveryFails() {
        when(users.existsByEmailIgnoreCase("new@example.com")).thenReturn(false);
        when(users.existsByUsernameIgnoreCase("new-member")).thenReturn(false);
        when(passwords.encode(anyString())).thenReturn("encoded-value");
        doThrow(new MailSendException("SMTP unavailable"))
                .when(mail).send(any(SimpleMailMessage.class));

        User user = new User("new-member", "new@example.com", "a-valid-password", null);

        assertDoesNotThrow(() -> service.register(user));

        verify(users).saveAndFlush(user);
        verify(otps).saveAndFlush(argThat(otp ->
                "new@example.com".equals(otp.getEmail())
                        && "encoded-value".equals(otp.getCode())));
        verify(otps).delete(argThat(otp ->
                "new@example.com".equals(otp.getEmail())
                        && "encoded-value".equals(otp.getCode())));
        verify(mail).send(any(SimpleMailMessage.class));
    }

    @Test
    void resendKeepsGenericOutcomeWhenVerificationEmailDeliveryFails() {
        User existingUser = new User("member", "member@example.com", "encoded-password", null);
        existingUser.setEnabled(false);
        when(users.findByEmailForUpdate("member@example.com")).thenReturn(java.util.Optional.of(existingUser));
        OTP previouslyUsableOtp = new OTP();
        previouslyUsableOtp.setEmail("member@example.com");
        previouslyUsableOtp.setCode("previously-usable-hash");
        previouslyUsableOtp.setExpiresAt(LocalDateTime.now(ZoneOffset.UTC).plusMinutes(5));
        previouslyUsableOtp.setFailedAttempts(2);
        previouslyUsableOtp.setSentAt(LocalDateTime.now(ZoneOffset.UTC).minusMinutes(5));
        when(otps.findByEmailForUpdate("member@example.com"))
                .thenReturn(java.util.Optional.of(previouslyUsableOtp));
        when(passwords.encode(anyString())).thenReturn("encoded-value");
        doThrow(new MailSendException("SMTP unavailable"))
                .when(mail).send(any(SimpleMailMessage.class));

        assertDoesNotThrow(() -> service.resendVerification("member@example.com"));

        verify(otps).saveAndFlush(argThat(otp ->
                otp != previouslyUsableOtp
                        && "member@example.com".equals(otp.getEmail())
                        && "encoded-value".equals(otp.getCode())));
        verify(otps).delete(argThat(otp ->
                otp != previouslyUsableOtp
                        && "member@example.com".equals(otp.getEmail())
                        && "encoded-value".equals(otp.getCode())));
        verify(otps, never()).delete(same(previouslyUsableOtp));
        verify(mail).send(any(SimpleMailMessage.class));
    }

    @Test
    void successfulResendReplacesTheOldOtpOnlyAfterEmailDelivery() {
        User existingUser = new User("member", "member@example.com", "encoded-password", null);
        existingUser.setEnabled(false);
        when(users.findByEmailForUpdate("member@example.com")).thenReturn(java.util.Optional.of(existingUser));

        OTP existingOtp = new OTP();
        existingOtp.setEmail("member@example.com");
        existingOtp.setCode("old-code-hash");
        existingOtp.setExpiresAt(LocalDateTime.now(ZoneOffset.UTC).plusMinutes(5));
        existingOtp.setFailedAttempts(2);
        existingOtp.setSentAt(LocalDateTime.now(ZoneOffset.UTC).minusMinutes(5));
        when(otps.findByEmailForUpdate("member@example.com")).thenReturn(java.util.Optional.of(existingOtp));
        when(passwords.encode(anyString())).thenReturn("new-code-hash");

        assertDoesNotThrow(() -> service.resendVerification("member@example.com"));

        org.mockito.InOrder order = inOrder(otps, mail);
        order.verify(otps).saveAndFlush(argThat(otp ->
                otp != existingOtp && "new-code-hash".equals(otp.getCode())));
        order.verify(mail).send(any(SimpleMailMessage.class));
        order.verify(otps).delete(same(existingOtp));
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
