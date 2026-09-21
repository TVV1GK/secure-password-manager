package hu.urvdvy.secure_password_manager.services.vault;

import java.util.UUID;

import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultSyncResponse;

public interface VaultService {

    VaultResponse fetch();

    VaultSyncResponse sync(UUID lastEventId);

    VaultItemResponse create(UUID itemId, String data);

    VaultItemResponse replace(UUID itemId, String data, UUID lastEventId);

    void delete(UUID itemId, UUID lastEventId);
}
