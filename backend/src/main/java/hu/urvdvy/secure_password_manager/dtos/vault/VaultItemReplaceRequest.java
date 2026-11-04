package hu.urvdvy.secure_password_manager.dtos.vault;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import java.util.UUID;

import hu.urvdvy.secure_password_manager.validators.annotations.MaxBytes;
import jakarta.validation.constraints.NotNull;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record VaultItemReplaceRequest(

        @NotNull(message = "{validation.vaultItem.data.required}")
        @MaxBytes(value = 32, unit = MaxBytes.Unit.KILOBYTE , message = "{validation.vaultItem.data.maxBytes}")
        String data,

        @NotNull(message = "{validation.vaultItem.lastEventId.required}")
        UUID lastEventId
) {
    public VaultItemReplaceRequest {
        data = trimToNull(data);
    }
}
