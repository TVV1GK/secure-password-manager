package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Duration;
import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.emailverification.EmailVerificationCodeCooldownResponse;

public class EmailVerificationCodeCooldownException extends ApiException {

    private final Long retryAfterMilliseconds;

    public EmailVerificationCodeCooldownException(
            String reason,
            Duration retryAfterMilliseconds) {
        super(HttpStatus.TOO_MANY_REQUESTS, reason);
        this.retryAfterMilliseconds = retryAfterMilliseconds.toMillis();
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new EmailVerificationCodeCooldownResponse(
                timestamp, getStatusCode().value(), getReason(), retryAfterMilliseconds);
    }
}
