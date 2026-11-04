package hu.urvdvy.secure_password_manager.dtos.vault;

import java.util.UUID;

import jakarta.validation.constraints.NotNull;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record VaultItemDeleteRequest(

        @NotNull(message = "{validation.vaultItem.lastEventId.required}")
        UUID lastEventId
) {
}
