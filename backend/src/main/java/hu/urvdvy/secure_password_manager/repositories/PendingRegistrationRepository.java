package hu.urvdvy.secure_password_manager.repositories;

import hu.urvdvy.secure_password_manager.entities.PendingRegistration;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PendingRegistrationRepository extends JpaRepository<PendingRegistration, UUID> {

    Optional<PendingRegistration> findByTokenHash(String tokenHash);

    Optional<PendingRegistration> findByEmail(String email);

    @Transactional
    void deleteByEmail(String email);

    @Transactional
    void deleteAllByExpiresAtBefore(Instant now);
}
