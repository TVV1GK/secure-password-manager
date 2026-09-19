package hu.urvdvy.secure_password_manager.dtos.twofactor;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record TwoFactorRequest(

        @NotNull(message = "{validation.twoFactor.method.required}")
        TwoFactorMethod method,

        @NotBlank(message = "{validation.twoFactor.code.required}")
        @Size(max = 16, message = "{validation.twoFactor.code.maxSize}")
        String code
) {
    public TwoFactorRequest {
        code = trimToNull(code);
    }
}
