package hu.urvdvy.secure_password_manager.dtos.twofactor;

import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record TwoFactorRequest(

        @NotNull(message = "{validation.twoFactor.method.required}")
        TwoFactorMethod method,

        @Size(max = 128, message = "{validation.twoFactor.code.maxSize}")
        String code
) {
}
