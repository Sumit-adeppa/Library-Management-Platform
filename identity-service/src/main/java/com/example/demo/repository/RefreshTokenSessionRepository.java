package com.example.demo.repository;

import com.example.demo.entity.RefreshTokenSession;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenSessionRepository extends JpaRepository<RefreshTokenSession, UUID> {
    Optional<RefreshTokenSession> findByTokenHash(String tokenHash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select session from RefreshTokenSession session where session.tokenHash = :tokenHash")
    Optional<RefreshTokenSession> findByTokenHashForUpdate(@Param("tokenHash") String tokenHash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select session from RefreshTokenSession session where session.familyId = :familyId")
    List<RefreshTokenSession> findAllByFamilyIdForUpdate(@Param("familyId") UUID familyId);

    /**
     * Retain every token hash while any token in the same family is still
     * inside its replay-detection retention window. Removing an old rotated
     * token while a descendant remains active would make replay undetectable.
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query(value = """
            delete from refresh_token_sessions expired
            where expired.expires_at < :cutoff
              and not exists (
                  select 1
                  from refresh_token_sessions family_member
                  where family_member.family_id = expired.family_id
                    and family_member.expires_at >= :cutoff
              )
            """, nativeQuery = true)
    int deleteExpiredFamiliesBefore(@Param("cutoff") Instant cutoff);
}
