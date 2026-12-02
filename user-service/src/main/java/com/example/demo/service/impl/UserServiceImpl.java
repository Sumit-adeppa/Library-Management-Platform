package com.example.demo.service.impl;

import com.example.demo.dto.CredentialPrincipalResponse;
import com.example.demo.dto.UserProfileResponse;
import com.example.demo.entity.OTP;
import com.example.demo.entity.User;
import com.example.demo.enums.Role;
import com.example.demo.repository.OTPRepository;
import com.example.demo.repository.UserRepository;
import com.example.demo.service.UserService;

import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

	private static final int OTP_LENGTH = 6;
	private static final int OTP_BOUND = 1_000_000;
	private static final int BCRYPT_MAX_BYTES = 72;
    private static final Logger log = LoggerFactory.getLogger(UserServiceImpl.class);

	private final UserRepository userRepository;
	private final OTPRepository otpRepository;
	private final PasswordEncoder passwordEncoder;
	private final JavaMailSender mailSender;

	private final SecureRandom secureRandom = new SecureRandom();

	private String dummyPasswordHash;
	private String dummyOtpHash;

	@Value("${app.otp.expiry-minutes:10}") 
	private long otpExpiryMinutes = 10;

	@Value("${app.otp.max-failed-attempts:5}") 
	private int maxFailedAttempts = 5;

	@Value("${app.otp.resend-cooldown-seconds:60}") 
	private long resendCooldownSeconds = 60;

	@Value("${app.mail.from:noreply@library.local}") 
	private String fromAddress = "noreply@library.local";

	@Value("${app.unverified-account.retention-days:7}")
	private int unverifiedAccountRetentionDays = 7;

	@Value("${app.unverified-account.cleanup-batch-size:100}")
	private int unverifiedAccountCleanupBatchSize = 100;

	@PostConstruct
	public void initializeDummyPasswordHash() {
		if (unverifiedAccountRetentionDays < 1
				|| unverifiedAccountCleanupBatchSize < 1
				|| unverifiedAccountCleanupBatchSize > 500) {
			throw new IllegalStateException(
						"Unverified-account retention and cleanup batch settings are invalid.");
		}
		this.dummyPasswordHash = passwordEncoder.encode(UUID.randomUUID().toString());
		this.dummyOtpHash = passwordEncoder.encode(UUID.randomUUID().toString());
	}

	@Override
	@Transactional
	public void register(User user) {
		if (user == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Registration details are required.");
		}

		String email = normalizeEmail(user.getEmail());
		String username = normalizeUsername(user.getUsername());
		String rawPassword = validatePassword(user.getPassword());

		if (userRepository.existsByEmailIgnoreCase(email)
				|| userRepository.existsByUsernameIgnoreCase(username)) {
			// Keep the public registration response indistinguishable for existing accounts.
			return;
		}

		user.setEmail(email);
		user.setUsername(username);
		user.setPassword(passwordEncoder.encode(rawPassword));
		user.setRole(Role.MEMBER);
		user.setEnabled(false);

		userRepository.saveAndFlush(user);

		issueVerificationCode(email);
	}

	@Override
	@Transactional(readOnly = true)
	public boolean registrationIdentityExists(String emailAddress, String usernameValue) {
		String email = normalizeEmail(emailAddress);
		String username = normalizeUsername(usernameValue);
		return userRepository.existsByEmailIgnoreCase(email)
				|| userRepository.existsByUsernameIgnoreCase(username);
	}

	@Override
	@Transactional(noRollbackFor = ResponseStatusException.class)
	public void verifyEmail(String emailAddress, String submittedCode) {

		String email = normalizeEmail(emailAddress);

		User user = userRepository.findByEmailForUpdate(email).orElse(null);

		OTP otp = otpRepository.findByEmailForUpdate(email).orElse(null);

		// Always perform one BCrypt comparison, even when the account or OTP is
		// absent, so the expensive verification step does not disclose account state.
		String submittedValue = submittedCode == null ? "" : submittedCode;
		String storedHash = otp == null ? dummyOtpHash : otp.getCode();
		boolean codeMatches = passwordEncoder.matches(submittedValue, storedHash);

		if (user == null || otp == null) {
			throw invalidOrExpiredCode();
		}

		LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
		if (!otp.getExpiresAt().isAfter(now)) {
			otpRepository.delete(otp);
			throw invalidOrExpiredCode();
		}

		if (otp.getFailedAttempts() >= maxFailedAttempts) {
			throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Too many verification attempts. Request a new code.");
		}
		
		if (!codeMatches) {
			otp.setFailedAttempts(otp.getFailedAttempts() + 1);
			
			otpRepository.save(otp);
			
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The verification code is invalid.");
		}
		
		user.setEnabled(true);
		
		userRepository.save(user);
		
		otpRepository.delete(otp);
	}

	@Override
	@Transactional
	public void resendVerification(String emailAddress) {
		String email = normalizeEmail(emailAddress);
		User user = userRepository.findByEmailForUpdate(email).orElse(null);
		if (user == null || user.isEnabled()) return;
		OTP existingOtp = otpRepository.findByEmailForUpdate(email).orElse(null);
		if (existingOtp != null) {
			LocalDateTime nextAllowedAt = existingOtp.getSentAt().plusSeconds(resendCooldownSeconds);
			if (nextAllowedAt.isAfter(LocalDateTime.now(ZoneOffset.UTC))) return;
		}
		// Keep the previous code until the replacement email is accepted.
		if (issueVerificationCode(email) && existingOtp != null) {
			otpRepository.delete(existingOtp);
		}
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<UUID> resolveLoginAccountId(String identifier) {
		String normalized = normalizeIdentifier(identifier);
		if (normalized.isBlank()) return Optional.empty();

		return userRepository.findByEmailIgnoreCase(normalized)
				.or(() -> userRepository.findByUsernameIgnoreCase(normalized))
				.map(User::getId);
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<CredentialPrincipalResponse> verifyCredentials(String identifier, String rawPassword) {
		
		String normalized = normalizeIdentifier(identifier);
		
		Optional<User> candidate = normalized.isBlank() ? Optional.empty()
				: userRepository.findByEmailIgnoreCase(normalized)
				.or(() -> userRepository.findByUsernameIgnoreCase(normalized));
		
		boolean validLength = rawPassword != null
				&& rawPassword.getBytes(StandardCharsets.UTF_8).length <= BCRYPT_MAX_BYTES;
		
		String hash = candidate.map(User::getPassword).orElse(dummyPasswordHash);
		
		boolean matches = passwordEncoder.matches(validLength ? rawPassword : "", hash);
		if (candidate.isEmpty() || !candidate.get().isEnabled() || !validLength || !matches)
			return Optional.empty();
		
		return Optional.of(toPrincipal(candidate.get()));
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<CredentialPrincipalResponse> findPrincipal(UUID userId) {
		return userRepository.findById(userId).filter(User::isEnabled).map(this::toPrincipal);
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<UserProfileResponse> getProfile(UUID userId) {
		return userRepository.findById(userId).filter(User::isEnabled)
				.map(user -> new UserProfileResponse(user.getId(), user.getUsername(), user.getEmail(), user.getRole()));
	}

	private CredentialPrincipalResponse toPrincipal(User user) {
		List<String> authorities = user.getAuthorities().stream()
				.map(authority -> authority.getAuthority()).toList();
		return new CredentialPrincipalResponse(user.getId(), authorities);
	}


	@Scheduled(fixedDelayString = "${app.otp.cleanup-interval-ms:3600000}")
	@Transactional
	public void cleanupExpiredOtps() {
		LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);

		// Match verifyEmail's lock order: acquire account-row locks first, then
		// touch associated OTP rows. This avoids user/OTP lock-order deadlocks.
		List<User> staleUsers = userRepository.findStaleUnverifiedForCleanup(
				now.minusDays(unverifiedAccountRetentionDays),
				PageRequest.of(0, unverifiedAccountCleanupBatchSize, Sort.by("createdAt").ascending()));
		if (!staleUsers.isEmpty()) {
			List<String> staleEmails = staleUsers.stream().map(User::getEmail).toList();
			otpRepository.deleteByEmailIn(staleEmails);
			userRepository.deleteAll(staleUsers);
		}

		// Delete other expired OTP rows only after the stale-account lock phase.
		otpRepository.deleteExpired(now);
	}

	private boolean issueVerificationCode(String email) {
		String rawCode = String.format(Locale.ROOT, "%0" + OTP_LENGTH + "d", secureRandom.nextInt(OTP_BOUND));
		LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
		OTP otp = new OTP();
		otp.setEmail(email);
		otp.setCode(passwordEncoder.encode(rawCode));
		otp.setExpiresAt(now.plusMinutes(otpExpiryMinutes));
		otp.setFailedAttempts(0);
		otpRepository.saveAndFlush(otp);
		SimpleMailMessage message = new SimpleMailMessage();
		message.setFrom(fromAddress);
		message.setTo(email);
		message.setSubject("Verify your Library Management Platform account");
		message.setText("Your verification code is " + rawCode + ". It expires in "
				+ otpExpiryMinutes + " minutes. Do not share this code with anyone.");
		try {
			mailSender.send(message);
			return true;
		} catch (MailException exception) {
			// Remove only the code that was not delivered. During resend the
			// previous OTP remains usable; during registration the account stays pending.
			otpRepository.delete(otp);
			log.warn("Verification email delivery failed; the account remains pending ({}).",
					exception.getClass().getSimpleName());
			return false;
		}
	}

	private String normalizeEmail(String email) {
		if (email == null || email.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Email is required.");
		return email.trim().toLowerCase(Locale.ROOT);
	}

	private String normalizeUsername(String username) {
		if (username == null || username.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Username is required.");
		return username.trim().toLowerCase(Locale.ROOT);
	}

	private String normalizeIdentifier(String identifier) {
		return identifier == null ? "" : identifier.trim().toLowerCase(Locale.ROOT);
	}

	private String validatePassword(String password) {
		if (password == null || password.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password is required.");
		if (password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES)
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must not exceed 72 bytes when encoded as UTF-8.");
		return password;
	}

	private ResponseStatusException invalidOrExpiredCode() {
		return new ResponseStatusException(HttpStatus.BAD_REQUEST, "The verification code is invalid or expired.");
	}
}
