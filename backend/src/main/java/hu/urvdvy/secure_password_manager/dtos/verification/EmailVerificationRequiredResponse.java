package hu.urvdvy.secure_password_manager.dtos.verification;

import java.time.Instant;

public record EmailVerificationRequiredResponse(

        Instant timestamp,
        int status,
        String error,
        String verificationToken
) {
}
