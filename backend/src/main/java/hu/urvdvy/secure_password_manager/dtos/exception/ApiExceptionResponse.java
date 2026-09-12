package hu.urvdvy.secure_password_manager.dtos.exception;

import java.time.Instant;

import com.fasterxml.jackson.annotation.JsonInclude;

public record ApiExceptionResponse(

        Instant timestamp,
        int status,
        String error,

        @JsonInclude(JsonInclude.Include.NON_NULL)
        Throwable cause
) {
}
