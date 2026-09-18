package hu.urvdvy.secure_password_manager.dtos.verification;

import java.time.Instant;

import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;

public record EmailVerificationRequiredResponse(

        Instant timestamp,
        int status,
        String error,
        String verificationToken,
        EmailVerificationPurpose purpose
) {
}
