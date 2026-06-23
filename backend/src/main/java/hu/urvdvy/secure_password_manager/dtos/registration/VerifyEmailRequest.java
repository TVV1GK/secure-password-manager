package hu.urvdvy.secure_password_manager.dtos.registration;

import jakarta.validation.constraints.NotBlank;

public record VerifyEmailRequest(

        @NotBlank(message = "Token is required.")
        String token
) { }
