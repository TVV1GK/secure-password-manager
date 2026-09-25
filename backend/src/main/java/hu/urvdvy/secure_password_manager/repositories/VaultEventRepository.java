package hu.urvdvy.secure_password_manager.repositories;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.domain.Limit;
import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.VaultEvent;

public interface VaultEventRepository extends JpaRepository<VaultEvent, VaultEvent.VaultEventId> {

    Optional<VaultEvent> findByAccountAndId(Account account, UUID id);

    Optional<VaultEvent> findFirstByAccountOrderByVersionDesc(Account account);

    Optional<VaultEvent> findFirstByAccountAndVaultItemIdOrderByVersionDesc(Account account, UUID vaultItemId);

    List<VaultEvent> findAllByAccountAndVersionGreaterThanOrderByVersionAsc(
            Account account, long version, Limit limit);
}
