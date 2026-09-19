package hu.urvdvy.secure_password_manager.dtos.twofactor;

import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorType;
import jakarta.validation.constraints.NotNull;

public record DisableTwoFactorRequest(

        @NotNull(message = "{validation.twoFactor.type.required}")
        TwoFactorType type
) {
}
