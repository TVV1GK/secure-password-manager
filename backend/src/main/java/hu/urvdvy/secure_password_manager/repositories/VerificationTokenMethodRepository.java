package hu.urvdvy.secure_password_manager.repositories;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.VerificationToken;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;

public interface VerificationTokenMethodRepository extends JpaRepository<VerificationTokenMethod, UUID> {

    Optional<VerificationTokenMethod> findByVerificationTokenAndMethodName(
            VerificationToken verificationToken,
            String methodName);

    List<VerificationTokenMethod> findAllByVerificationToken(VerificationToken verificationToken);
}
