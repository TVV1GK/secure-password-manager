package hu.urvdvy.secure_password_manager.dtos.exception;

import java.time.Instant;

public record ExceptionResponse(

        Instant timestamp,
        int status,
        String error
) { }
