package hu.urvdvy.secure_password_manager.dtos.registration;

import jakarta.validation.constraints.NotNull;

import static org.apache.commons.lang3.StringUtils.trimToNull;

public record VerifyEmailRequest(

        @NotNull(message = "Token is required.")
        String token
) {
    public VerifyEmailRequest {
        token = trimToNull(token);
    }
}
