package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import jakarta.persistence.LockModeType;

public interface EmailVerificationTokenRepository extends JpaRepository<EmailVerificationToken, UUID> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<EmailVerificationToken> findByTokenHashAndExpiresAtBefore(String tokenHash, Instant expiresAtBefore);

    void deleteAllByExpiresAtBefore(Instant expiresAtBefore);
}
