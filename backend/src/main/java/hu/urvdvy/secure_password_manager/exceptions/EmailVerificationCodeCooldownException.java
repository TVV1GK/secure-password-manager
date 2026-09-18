package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.emailverification.EmailVerificationCodeCooldownResponse;

public class EmailVerificationCodeCooldownException extends ApiException {

    private final long retryAfterMilliseconds;

    public EmailVerificationCodeCooldownException(
            String reason,
            long retryAfterMilliseconds) {
        super(HttpStatus.TOO_MANY_REQUESTS, reason);
        this.retryAfterMilliseconds = retryAfterMilliseconds;
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new EmailVerificationCodeCooldownResponse(
                timestamp, getStatusCode().value(), getReason(), retryAfterMilliseconds);
    }
}
