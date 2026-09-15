package hu.urvdvy.secure_password_manager.dtos.twofactor;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record TwoFactorRequest(

        @NotBlank(message = "{validation.twoFactor.type.required}")
        @Size(max = 16, message = "{validation.twoFactor.type.maxSize}")
        String type,

        @NotBlank(message = "{validation.twoFactor.code.required}")
        @Size(max = 16, message = "{validation.twoFactor.code.maxSize}")
        String code
) {
    public TwoFactorRequest {
        type = trimToNull(type);
        code = trimToNull(code);
    }
}
