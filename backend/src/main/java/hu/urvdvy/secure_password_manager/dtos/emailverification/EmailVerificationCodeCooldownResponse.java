package hu.urvdvy.secure_password_manager.dtos.emailverification;

import java.time.Instant;

public record EmailVerificationCodeCooldownResponse(

        Instant timestamp,
        int status,
        String error,
        Long retryAfterMilliseconds
) {
}
