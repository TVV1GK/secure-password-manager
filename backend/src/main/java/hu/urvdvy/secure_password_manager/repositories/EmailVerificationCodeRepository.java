package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationCode;

public interface EmailVerificationCodeRepository extends JpaRepository<EmailVerificationCode, UUID> {

    List<EmailVerificationCode> findAllByEmailAndExpiresAtBeforeOrderByCreatedAtDesc(String email, Instant expiresAtBefore);

    @Modifying
    void deleteAllByEmail(String email);

    @Modifying
    void deleteAllByExpiresAtBefore(Instant now);
}
