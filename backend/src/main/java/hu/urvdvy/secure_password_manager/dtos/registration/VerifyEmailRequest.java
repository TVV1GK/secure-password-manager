package hu.urvdvy.secure_password_manager.dtos.registration;

import hu.urvdvy.secure_password_manager.dtos.DtoHelper;
import jakarta.validation.constraints.NotNull;

public record VerifyEmailRequest(

        @NotNull(message = "Token is required.")
        String token
) {
    public VerifyEmailRequest {
        token = DtoHelper.isNotBlank(token) ? token.trim() : null;
    }
}
