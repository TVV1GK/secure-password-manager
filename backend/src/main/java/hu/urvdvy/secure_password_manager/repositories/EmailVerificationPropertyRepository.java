package hu.urvdvy.secure_password_manager.repositories;

import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationProperties;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;

public interface EmailVerificationPropertyRepository extends JpaRepository<EmailVerificationProperties, UUID> {

    Optional<EmailVerificationProperties> findByVerificationTokenMethod(VerificationTokenMethod verificationTokenMethod);
}
