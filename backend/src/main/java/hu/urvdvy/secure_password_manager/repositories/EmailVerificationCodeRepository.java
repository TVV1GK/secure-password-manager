package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationCode;

public interface EmailVerificationCodeRepository extends JpaRepository<EmailVerificationCode, UUID> {

    Optional<EmailVerificationCode> findFirstByEmailAndExpiresAtAfterOrderByCreatedAtDesc(
            String email,
            Instant expiresAtAfter);

    List<EmailVerificationCode> findAllByEmailAndExpiresAtAfterOrderByCreatedAtDesc(
            String email,
            Instant expiresAtAfter);

    void deleteAllByEmail(String email);

    void deleteAllByExpiresAtBefore(Instant expiresAtBefore);
}
