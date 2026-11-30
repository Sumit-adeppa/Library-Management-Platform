package com.example.demo.service;

import com.example.demo.entity.RefreshTokenSession;
import com.example.demo.repository.RefreshTokenSessionRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class RefreshTokenSessionServiceTest {
    private RefreshTokenSessionRepository repository;
    private RefreshTokenSessionService service;

    @BeforeEach
    void setUp() {
        repository = mock(RefreshTokenSessionRepository.class);
        service = new RefreshTokenSessionService(repository, 3600);
    }

    @Test
    void rotatesActiveTokenAndPersistsOnlyItsHash() {
        String raw = "presented-refresh-token";
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        RefreshTokenSession current = new RefreshTokenSession(
                UUID.randomUUID(), userId, familyId, TokenHashing.sha256(raw),
                Instant.now().plusSeconds(3600), Instant.now());
        when(repository.findByTokenHashForUpdate(TokenHashing.sha256(raw)))
                .thenReturn(Optional.of(current));

        var result = service.rotate(raw);

        assertEquals(RefreshTokenSessionService.RotationStatus.ROTATED, result.status());
        assertEquals(userId, result.userId());
        assertEquals(familyId, result.familyId());
        assertNotNull(result.nextRawToken());
        assertNotEquals(raw, result.nextRawToken());
        assertNotNull(current.getRevokedAt());
        assertEquals(TokenHashing.sha256(result.nextRawToken()), current.getReplacedByHash());
        verify(repository).save(current);
        verify(repository).saveAndFlush(argThat(next ->
                next.getFamilyId().equals(familyId)
                        && next.getUserId().equals(userId)
                        && next.getTokenHash().equals(TokenHashing.sha256(result.nextRawToken()))));
    }

    @Test
    void reusedTokenRevokesTheWholeFamily() {
        String raw = "replayed-refresh-token";
        UUID familyId = UUID.randomUUID();
        RefreshTokenSession current = new RefreshTokenSession(
                UUID.randomUUID(), UUID.randomUUID(), familyId, TokenHashing.sha256(raw),
                Instant.now().plusSeconds(3600), Instant.now());
        current.setRevokedAt(Instant.now());
        RefreshTokenSession descendant = new RefreshTokenSession(
                UUID.randomUUID(), current.getUserId(), familyId, TokenHashing.sha256("descendant"),
                Instant.now().plusSeconds(3600), Instant.now());
        when(repository.findByTokenHashForUpdate(TokenHashing.sha256(raw)))
                .thenReturn(Optional.of(current));
        when(repository.findAllByFamilyIdForUpdate(familyId))
                .thenReturn(List.of(current, descendant));

        var result = service.rotate(raw);

        assertEquals(RefreshTokenSessionService.RotationStatus.REUSED, result.status());
        assertNotNull(descendant.getRevokedAt());
        verify(repository).saveAll(List.of(current, descendant));
    }

    @Test
    void expiredTokenIsRevokedAndNotRotated() {
        String raw = "expired-refresh-token";
        RefreshTokenSession current = new RefreshTokenSession(
                UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                TokenHashing.sha256(raw), Instant.now().minusSeconds(1), Instant.now().minusSeconds(3601));
        when(repository.findByTokenHashForUpdate(TokenHashing.sha256(raw)))
                .thenReturn(Optional.of(current));

        var result = service.rotate(raw);

        assertEquals(RefreshTokenSessionService.RotationStatus.EXPIRED, result.status());
        assertNotNull(current.getRevokedAt());
        verify(repository).save(current);
        verify(repository, never()).saveAndFlush(any(RefreshTokenSession.class));
    }

    @Test
    void blankOrUnknownTokenIsRejectedWithoutDatabaseMutation() {
        assertEquals(RefreshTokenSessionService.RotationStatus.INVALID, service.rotate(" ").status());
        when(repository.findByTokenHashForUpdate(TokenHashing.sha256("unknown")))
                .thenReturn(Optional.empty());
        assertEquals(RefreshTokenSessionService.RotationStatus.INVALID, service.rotate("unknown").status());
        verify(repository, never()).save(any(RefreshTokenSession.class));
        verify(repository, never()).saveAndFlush(any(RefreshTokenSession.class));
    }
}
