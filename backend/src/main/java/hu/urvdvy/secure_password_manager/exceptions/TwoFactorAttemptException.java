package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Duration;
import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorAttemptResponse;

public class TwoFactorAttemptException extends ApiException {

    private final Integer triesLeft;
    private final Long retryAfterMilliseconds;

    public TwoFactorAttemptException(HttpStatus status, String reason, Integer triesLeft, Duration retryAfter) {
        super(status, reason);
        this.triesLeft = triesLeft;
        this.retryAfterMilliseconds = retryAfter == null ? null : retryAfter.toMillis();
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new TwoFactorAttemptResponse(
                timestamp,
                getStatusCode().value(),
                getReason(),
                triesLeft,
                retryAfterMilliseconds);
    }
}
