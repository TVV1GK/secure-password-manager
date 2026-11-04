package hu.urvdvy.secure_password_manager.dtos.vault;

import java.time.Instant;
import java.util.UUID;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record VaultItemResponse(

        UUID id,
        String data,
        Instant createdAt,
        Instant updatedAt
) {
}
