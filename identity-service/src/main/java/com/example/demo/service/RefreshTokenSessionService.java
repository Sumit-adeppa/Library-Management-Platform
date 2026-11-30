package com.example.demo.service;

import com.example.demo.entity.RefreshTokenSession;
import com.example.demo.repository.RefreshTokenSessionRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class RefreshTokenSessionService {
    private final RefreshTokenSessionRepository repository;
    private final long ttlSeconds;
    private final SecureRandom secureRandom = new SecureRandom();

    public RefreshTokenSessionService(RefreshTokenSessionRepository repository,
            @Value("${app.jwt.refresh-token-ttl-seconds:604800}") long ttlSeconds) {
        if (ttlSeconds < 3600 || ttlSeconds > 2_592_000)
            throw new IllegalArgumentException("Refresh-token TTL must be between 1 hour and 30 days.");
        this.repository = repository;
        this.ttlSeconds = ttlSeconds;
    }

    @Transactional
    public RefreshTokenGrant create(UUID userId) {
        String raw = newToken();
        Instant now = Instant.now();
        UUID family = UUID.randomUUID();
        repository.save(new RefreshTokenSession(UUID.randomUUID(), userId, family,
                TokenHashing.sha256(raw), now.plusSeconds(ttlSeconds), now));
        return new RefreshTokenGrant(raw, family);
    }

    @Transactional(readOnly = true)
    public RefreshTokenInspection inspect(String raw) {
        if (raw == null || raw.isBlank()) return RefreshTokenInspection.invalid();
        Optional<RefreshTokenSession> found = repository.findByTokenHash(TokenHashing.sha256(raw));
        if (found.isEmpty()) return RefreshTokenInspection.invalid();
        RefreshTokenSession session = found.get();
        if (session.getRevokedAt() != null || session.getReplacedByHash() != null)
            return RefreshTokenInspection.reused(session.getUserId(), session.getFamilyId());
        if (!session.getExpiresAt().isAfter(Instant.now()))
            return RefreshTokenInspection.expired(session.getUserId(), session.getFamilyId());
        return RefreshTokenInspection.active(session.getUserId(), session.getFamilyId());
    }

    @Transactional
    public RotationResult rotate(String raw) {
        if (raw == null || raw.isBlank()) return RotationResult.invalid();
        Optional<RefreshTokenSession> found = repository.findByTokenHashForUpdate(TokenHashing.sha256(raw));
        if (found.isEmpty()) return RotationResult.invalid();

        RefreshTokenSession current = found.get();
        Instant now = Instant.now();
        if (current.getRevokedAt() != null || current.getReplacedByHash() != null) {
            revokeFamilyWithinTransaction(current.getFamilyId(), now);
            return RotationResult.reused(current.getFamilyId());
        }
        if (!current.getExpiresAt().isAfter(now)) {
            current.setRevokedAt(now);
            repository.save(current);
            return RotationResult.expired(current.getFamilyId());
        }

        String nextRaw = newToken();
        String nextHash = TokenHashing.sha256(nextRaw);
        RefreshTokenSession replacement = new RefreshTokenSession(
                UUID.randomUUID(), current.getUserId(), current.getFamilyId(),
                nextHash, now.plusSeconds(ttlSeconds), now);
        current.setRevokedAt(now);
        current.setReplacedByHash(nextHash);
        repository.save(current);
        repository.saveAndFlush(replacement);
        return RotationResult.rotated(current.getUserId(), current.getFamilyId(), nextRaw);
    }

    @Transactional
    public void revokeFamily(UUID familyId) {
        if (familyId != null) revokeFamilyWithinTransaction(familyId, Instant.now());
    }

    @Transactional
    public void revoke(String raw) {
        if (raw == null || raw.isBlank()) return;
        repository.findByTokenHashForUpdate(TokenHashing.sha256(raw))
                .ifPresent(session -> revokeFamilyWithinTransaction(session.getFamilyId(), Instant.now()));
    }

    @Scheduled(fixedDelayString = "${app.jwt.revocation-cleanup-delay-ms:3600000}")
    @Transactional
    public void cleanupExpiredSessions() {
        repository.deleteExpiredFamiliesBefore(Instant.now().minus(Duration.ofDays(7)));
    }

    private void revokeFamilyWithinTransaction(UUID familyId, Instant now) {
        List<RefreshTokenSession> sessions = repository.findAllByFamilyIdForUpdate(familyId);
        for (RefreshTokenSession session : sessions) {
            if (session.getRevokedAt() == null) session.setRevokedAt(now);
        }
        repository.saveAll(sessions);
    }

    private String newToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public record RefreshTokenGrant(String rawToken, UUID familyId) {}

    public record RefreshTokenInspection(InspectionStatus status, UUID userId, UUID familyId) {
        static RefreshTokenInspection invalid() { return new RefreshTokenInspection(InspectionStatus.INVALID, null, null); }
        static RefreshTokenInspection active(UUID user, UUID family) { return new RefreshTokenInspection(InspectionStatus.ACTIVE, user, family); }
        static RefreshTokenInspection reused(UUID user, UUID family) { return new RefreshTokenInspection(InspectionStatus.REUSED, user, family); }
        static RefreshTokenInspection expired(UUID user, UUID family) { return new RefreshTokenInspection(InspectionStatus.EXPIRED, user, family); }
    }

    public enum InspectionStatus { ACTIVE, REUSED, EXPIRED, INVALID }

    public record RotationResult(RotationStatus status, UUID userId, UUID familyId, String nextRawToken) {
        static RotationResult invalid() { return new RotationResult(RotationStatus.INVALID, null, null, null); }
        static RotationResult reused(UUID family) { return new RotationResult(RotationStatus.REUSED, null, family, null); }
        static RotationResult expired(UUID family) { return new RotationResult(RotationStatus.EXPIRED, null, family, null); }
        static RotationResult rotated(UUID user, UUID family, String token) { return new RotationResult(RotationStatus.ROTATED, user, family, token); }
    }

    public enum RotationStatus { ROTATED, REUSED, EXPIRED, INVALID }
}
