package hu.urvdvy.secure_password_manager.dtos.vault;

import java.util.List;
import java.util.UUID;

public record VaultSyncResponse(

        List<VaultItemResponse> itemsCreated,
        List<VaultItemResponse> itemsUpdated,
        List<UUID> itemsDeleted,
        UUID latestEventId,
        boolean fullSync
) {
}
