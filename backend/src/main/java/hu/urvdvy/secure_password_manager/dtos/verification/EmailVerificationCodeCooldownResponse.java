package hu.urvdvy.secure_password_manager.dtos.verification;

import java.time.Instant;

public record EmailVerificationCodeCooldownResponse(

        Instant timestamp,
        int status,
        String error,
        long retryAfterMilliseconds
) {
}
