package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.LoginAttempt;

public interface LoginAttemptRepository extends JpaRepository<LoginAttempt, UUID> {

    List<LoginAttempt> findAllByEmailAndCreatedAtAfterOrderByCreatedAtAsc(String email, Instant createdAtAfter);

    void deleteAllByEmail(String email);

    void deleteAllByCreatedAtBefore(Instant createdAtBefore);
}
