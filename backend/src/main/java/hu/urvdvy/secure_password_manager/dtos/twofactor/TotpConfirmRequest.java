package hu.urvdvy.secure_password_manager.dtos.twofactor;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record TotpConfirmRequest(

        @NotBlank(message = "{validation.twoFactor.code.required}")
        @Size(max = 128, message = "{validation.twoFactor.code.maxSize}")
        String code
) {
    public TotpConfirmRequest {
        code = trimToNull(code);
    }
}
