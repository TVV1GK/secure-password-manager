package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Duration;
import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.attempt.AttemptResponse;

public class AttemptException extends ApiException {

    private final Integer triesLeft;
    private final Long retryAfterMilliseconds;

    public AttemptException(HttpStatus status, String reason, Integer triesLeft, Duration retryAfter) {
        super(status, reason);
        this.triesLeft = triesLeft;
        this.retryAfterMilliseconds = retryAfter == null ? null : retryAfter.toMillis();
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new AttemptResponse(
                timestamp,
                getStatusCode().value(),
                getReason(),
                triesLeft,
                retryAfterMilliseconds);
    }
}
