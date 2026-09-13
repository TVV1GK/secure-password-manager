package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;

import hu.urvdvy.secure_password_manager.entities.VerificationToken;
import jakarta.persistence.LockModeType;

public interface VerificationTokenRepository extends JpaRepository<VerificationToken, UUID> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<VerificationToken> findByTokenHash(String tokenHash);

    @Modifying
    void deleteAllByExpiresAtBefore(Instant expiresAtBefore);
}
