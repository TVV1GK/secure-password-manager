package hu.urvdvy.secure_password_manager.dtos.emailverification;

import java.time.Instant;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record EmailVerificationCodeCooldownResponse(

        Instant timestamp,
        int status,
        String error,
        Long retryAfterMilliseconds
) {
}
