package hu.urvdvy.secure_password_manager.dtos.attempt;

import java.time.Instant;

import com.fasterxml.jackson.annotation.JsonInclude;

public record AttemptResponse(

        Instant timestamp,
        int status,
        String error,

        @JsonInclude(JsonInclude.Include.NON_NULL)
        Integer triesLeft,

        @JsonInclude(JsonInclude.Include.NON_NULL)
        Long retryAfterMilliseconds
) {
}
