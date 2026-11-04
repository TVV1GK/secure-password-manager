package hu.urvdvy.secure_password_manager.dtos.vault;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import hu.urvdvy.secure_password_manager.validators.annotations.MaxBytes;
import jakarta.validation.constraints.NotNull;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record VaultItemCreateRequest(

        @NotNull(message = "{validation.vaultItem.data.required}")
        @MaxBytes(value = 32, unit = MaxBytes.Unit.KILOBYTE , message = "{validation.vaultItem.data.maxBytes}")
        String data
) {
    public VaultItemCreateRequest {
        data = trimToNull(data);
    }
}
