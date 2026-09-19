package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorFailedAttempt;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorType;

public interface TwoFactorFailedAttemptRepository extends JpaRepository<TwoFactorFailedAttempt, UUID> {

    List<TwoFactorFailedAttempt> findAllByAccountAndTypeAndCreatedAtAfterOrderByCreatedAtAsc(
            Account account, TwoFactorType type, Instant createdAtAfter);

    void deleteAllByAccountAndType(Account account, TwoFactorType type);

    void deleteAllByAccount(Account account);

    void deleteAllByTypeAndCreatedAtBefore(TwoFactorType type, Instant createdAtBefore);
}
