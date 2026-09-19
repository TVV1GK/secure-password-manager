package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorFailedAttempt;

public interface TwoFactorFailedAttemptRepository extends JpaRepository<TwoFactorFailedAttempt, UUID> {

    List<TwoFactorFailedAttempt> findAllByAccountAndMethodAndCreatedAtAfterOrderByCreatedAtAsc(
            Account account, String method, Instant createdAtAfter);

    void deleteAllByAccountAndMethod(Account account, String method);

    void deleteAllByMethodAndCreatedAtBefore(String method, Instant createdAtBefore);
}
