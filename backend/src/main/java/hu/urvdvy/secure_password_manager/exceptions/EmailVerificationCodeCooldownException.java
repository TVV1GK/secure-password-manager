package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.verification.EmailVerificationCodeCooldownResponse;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

public class EmailVerificationCodeCooldownException extends ApiException {

    private final long retryAfterMilliseconds;

    public EmailVerificationCodeCooldownException(
            long retryAfterMilliseconds,
            LocalizationService ls) {
        super(HttpStatus.TOO_MANY_REQUESTS,
                ls.t("error.verification.email.code.cooldown", retryAfterSeconds(retryAfterMilliseconds)));
        this.retryAfterMilliseconds = retryAfterMilliseconds;
    }

    private static long retryAfterSeconds(long retryAfterMilliseconds) {
        return Math.max(1L, (retryAfterMilliseconds + 999L) / 1000L);
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new EmailVerificationCodeCooldownResponse(
                timestamp, getStatus().value(), getMessage(), retryAfterMilliseconds);
    }
}
