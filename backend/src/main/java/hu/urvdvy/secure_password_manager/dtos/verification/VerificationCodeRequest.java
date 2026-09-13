package hu.urvdvy.secure_password_manager.dtos.verification;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record VerificationCodeRequest(

        @NotBlank(message = "{validation.verification.email.code.required}")
        @Pattern(regexp = "^\\d{6}$", message = "{validation.verification.email.code.invalidFormat}")
        String code
) {
    public VerificationCodeRequest {
        code = trimToNull(code);
    }
}
