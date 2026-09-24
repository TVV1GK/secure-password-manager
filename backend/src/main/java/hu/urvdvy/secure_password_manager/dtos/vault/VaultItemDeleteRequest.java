package hu.urvdvy.secure_password_manager.dtos.vault;

import java.util.UUID;

import jakarta.validation.constraints.NotNull;

public record VaultItemDeleteRequest(

        @NotNull(message = "{validation.vaultItem.lastEventId.required}")
        UUID lastEventId
) {
}
