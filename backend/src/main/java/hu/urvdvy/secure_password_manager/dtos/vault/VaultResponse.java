package hu.urvdvy.secure_password_manager.dtos.vault;

import java.util.List;
import java.util.UUID;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record VaultResponse(

        List<VaultItemResponse> items,
        UUID latestEventId
) {
}
