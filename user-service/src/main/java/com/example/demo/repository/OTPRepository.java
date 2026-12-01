package com.example.demo.repository;

import com.example.demo.entity.OTP;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;

public interface OTPRepository extends JpaRepository<OTP, UUID> {

    Optional<OTP> findByEmailIgnoreCase(String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select o from OTP o where lower(o.email) = lower(:email)")
    Optional<OTP> findByEmailForUpdate(@Param("email") String email);

    @Modifying
    @Transactional
    @Query("delete from OTP o where o.expiresAt <= :now")
    int deleteExpired(@Param("now") LocalDateTime now);

    @Modifying
    @Query("delete from OTP o where o.email in :emails")
    int deleteByEmailIn(@Param("emails") Collection<String> emails);
}
