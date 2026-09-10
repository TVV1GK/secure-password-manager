package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.verification.EmailVerificationCodeCooldownResponse;
import lombok.Getter;

@Getter
public class EmailVerificationCodeCooldownException extends ApiException {

    private final long retryAfterMilliseconds;

    public EmailVerificationCodeCooldownException(long retryAfterMilliseconds) {
        long retryAfterSeconds = Math.max(1L, (retryAfterMilliseconds + 999L) / 1000L);
        super(HttpStatus.TOO_MANY_REQUESTS,
                "Verification code request is on cooldown. Please wait "
                        + retryAfterSeconds + " seconds before requesting a new code.");
        this.retryAfterMilliseconds = retryAfterMilliseconds;
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new EmailVerificationCodeCooldownResponse(
                timestamp, getStatus().value(), getMessage(), retryAfterMilliseconds);
    }
}
