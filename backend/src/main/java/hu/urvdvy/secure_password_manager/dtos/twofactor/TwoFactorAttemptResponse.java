package hu.urvdvy.secure_password_manager.dtos.twofactor;

import java.time.Instant;

import com.fasterxml.jackson.annotation.JsonInclude;

public record TwoFactorAttemptResponse(

        Instant timestamp,
        int status,
        String error,

        @JsonInclude(JsonInclude.Include.NON_NULL)
        Integer triesLeft,

        @JsonInclude(JsonInclude.Include.NON_NULL)
        Long retryAfterMilliseconds
) {
}
