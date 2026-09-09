package hu.urvdvy.secure_password_manager.dtos.verification;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record VerificationCodeRequest(

        @NotBlank(message = "Verification code is required.")
        @Pattern(regexp = "^\\d{6}$", message = "Verification code must be exactly 6 digits.")
        String code
) {
    public VerificationCodeRequest {
        code = trimToNull(code);
    }
}
