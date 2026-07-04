package hu.urvdvy.secure_password_manager.exceptions;

import hu.urvdvy.secure_password_manager.dtos.exception.ExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import jakarta.validation.ConstraintViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ValidationExceptionResponse> handleValidation(MethodArgumentNotValidException ex) {
        Map<String, Set<String>> errors = new LinkedHashMap<>();

        ex.getBindingResult().getFieldErrors().forEach(fieldError -> {
            String field = fieldError.getField();
            String message = fieldError.getDefaultMessage();
            errors.computeIfAbsent(field, _ -> new LinkedHashSet<>())
                    .add(message);
        });

        ValidationExceptionResponse response = new ValidationExceptionResponse(
                Instant.now(),
                HttpStatus.BAD_REQUEST.value(),
                errors
        );

        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);
    }

    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<ValidationExceptionResponse> handleValidation(ConstraintViolationException ex) {
        Map<String, Set<String>> errors = new LinkedHashMap<>();

        ex.getConstraintViolations().forEach(propertyError -> {
            String property = propertyError.getPropertyPath().toString();
            String message = propertyError.getMessage();
            errors.computeIfAbsent(property, _ -> new LinkedHashSet<>())
                    .add(message);
        });

        ValidationExceptionResponse response = new ValidationExceptionResponse(
                Instant.now(),
                HttpStatus.BAD_REQUEST.value(),
                errors
        );

        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);
    }

    @ExceptionHandler(FailedMailingException.class)
    public ResponseEntity<ExceptionResponse> handleInvalidToken(FailedMailingException ex) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(toResponse(HttpStatus.SERVICE_UNAVAILABLE, ex.getMessage()));
    }

    @ExceptionHandler(InvalidVerificationTokenException.class)
    public ResponseEntity<ExceptionResponse> handleInvalidToken(InvalidVerificationTokenException ex) {
        return ResponseEntity.status(HttpStatus.GONE)
                .body(toResponse(HttpStatus.GONE, ex.getMessage()));
    }

    private ExceptionResponse toResponse(HttpStatus status, String message) {
        return new ExceptionResponse(
                Instant.now(),
                status.value(),
                message
        );
    }
}
