package hu.urvdvy.secure_password_manager.repositories;

import java.time.Instant;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TotpUsedTimeStep;

public interface TotpUsedTimeStepRepository extends JpaRepository<TotpUsedTimeStep, TotpUsedTimeStep.TotpUsedTimeStepId> {

    boolean existsByAccountAndTimeStep(Account account, long timeStep);

    void deleteAllByAccount(Account account);

    void deleteAllByCreatedAtBefore(Instant createdAtBefore);
}
