package hu.urvdvy.secure_password_manager.dtos.emailverification;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants 
public record EmailVerificationCodeRequest(

        @NotBlank(message = "{validation.emailVerification.code.required}")
        @Pattern(regexp = "^\\d{6}$", message = "{validation.emailVerification.code.invalidFormat}")
        String code
) {
    public EmailVerificationCodeRequest {
        code = trimToNull(code);
    }
}
