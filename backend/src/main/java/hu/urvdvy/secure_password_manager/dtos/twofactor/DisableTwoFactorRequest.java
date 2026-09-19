package hu.urvdvy.secure_password_manager.dtos.twofactor;

import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import jakarta.validation.constraints.NotNull;

public record DisableTwoFactorRequest(

        @NotNull(message = "{validation.twoFactor.method.required}")
        TwoFactorMethod method
) {
}
