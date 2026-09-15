package hu.urvdvy.secure_password_manager.repositories;

import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorRecoveryCode;

public interface TwoFactorRecoveryCodeRepository extends JpaRepository<TwoFactorRecoveryCode, UUID> {

    Optional<TwoFactorRecoveryCode> findByAccountAndCodeHash(Account account, String codeHash);

    long countByAccountAndUsedAtIsNull(Account account);

    boolean existsByAccount(Account account);

    void deleteAllByAccount(Account account);
}
