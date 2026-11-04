package hu.urvdvy.secure_password_manager.testsupport;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.boot.test.context.TestComponent;
import org.springframework.transaction.support.TransactionTemplate;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.VaultEvent;
import hu.urvdvy.secure_password_manager.entities.VaultItem;
import hu.urvdvy.secure_password_manager.repositories.VaultEventRepository;
import hu.urvdvy.secure_password_manager.repositories.VaultItemRepository;
import hu.urvdvy.secure_password_manager.services.vault.VaultEventAction;
import lombok.RequiredArgsConstructor;

@TestComponent
@RequiredArgsConstructor
public class VaultSeeder {

    private final VaultItemRepository vaultItemRepository;
    private final VaultEventRepository vaultEventRepository;
    private final TransactionTemplate transactionTemplate;

    public VaultEvent createItem(Account account, UUID itemId, String data) {
        return transactionTemplate.execute(_ -> {
            vaultItemRepository.saveAndFlush(VaultItem.builder()
                    .id(itemId)
                    .account(account)
                    .data(data)
                    .build());
            return addEvent(account, itemId, VaultEventAction.CREATED);
        });
    }

    public VaultEvent replaceItem(Account account, UUID itemId, String data) {
        return transactionTemplate.execute(_ -> {
            VaultItem item = vaultItemRepository.findByAccountAndId(account, itemId).orElseThrow();
            item.setData(data);
            vaultItemRepository.saveAndFlush(item);
            return addEvent(account, itemId, VaultEventAction.REPLACED);
        });
    }

    public VaultEvent deleteItem(Account account, UUID itemId) {
        return transactionTemplate.execute(_ -> {
            vaultItemRepository.delete(vaultItemRepository.findByAccountAndId(account, itemId).orElseThrow());
            return addEvent(account, itemId, VaultEventAction.DELETED);
        });
    }

    public Optional<VaultItem> findItem(Account account, UUID itemId) {
        return vaultItemRepository.findByAccountAndId(account, itemId);
    }

    public List<VaultItem> itemsOf(Account account) {
        return vaultItemRepository.findAllByAccount(account);
    }

    public Optional<VaultEvent> latestEvent(Account account) {
        return vaultEventRepository.findFirstByAccountOrderByVersionDesc(account);
    }

    private VaultEvent addEvent(Account account, UUID itemId, VaultEventAction action) {
        long version = latestEvent(account).map(event -> event.getVersion() + 1L).orElse(0L);

        return vaultEventRepository.saveAndFlush(VaultEvent.builder()
                .account(account)
                .vaultItemId(itemId)
                .action(action)
                .version(version)
                .build());
    }
}
