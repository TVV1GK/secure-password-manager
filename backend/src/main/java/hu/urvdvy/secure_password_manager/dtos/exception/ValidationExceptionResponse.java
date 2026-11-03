package hu.urvdvy.secure_password_manager.dtos.exception;

import java.time.Instant;
import java.util.Map;
import java.util.Set;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record ValidationExceptionResponse(

        Instant timestamp,
        int status,
        Map<String, Set<String>> errors
) {
}
