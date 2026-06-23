package hu.urvdvy.secure_password_manager.dtos.registration;

public record VerifyEmailResponse(

        String email,
        boolean accountCreated
) { }
