package hu.urvdvy.secure_password_manager.repositories;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.VaultItem;

public interface VaultItemRepository extends JpaRepository<VaultItem, VaultItem.VaultItemId> {

    Optional<VaultItem> findByAccountAndId(Account account, UUID id);

    boolean existsByAccountAndId(Account account, UUID id);

    List<VaultItem> findAllByAccount(Account account);

    List<VaultItem> findAllByAccountAndIdIn(Account account, Collection<UUID> ids);
}
