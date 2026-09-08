package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import hu.urvdvy.secure_password_manager.dtos.exception.ExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import jakarta.validation.ConstraintViolationException;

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

        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(toValidationExceptionResponse(errors));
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

        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(toValidationExceptionResponse(errors));
    }

    @ExceptionHandler(FailedMailingException.class)
    public ResponseEntity<ExceptionResponse> handleInvalidToken(FailedMailingException ex) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(toExceptionResponse(HttpStatus.SERVICE_UNAVAILABLE, ex.getMessage()));
    }

    @ExceptionHandler(InvalidVerificationTokenException.class)
    public ResponseEntity<ExceptionResponse> handleInvalidToken(InvalidVerificationTokenException ex) {
        return ResponseEntity.status(HttpStatus.GONE)
                .body(toExceptionResponse(HttpStatus.GONE, ex.getMessage()));
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ExceptionResponse> handleInvalidCredentials(InvalidCredentialsException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(toExceptionResponse(HttpStatus.UNAUTHORIZED, ex.getMessage()));
    }

    @ExceptionHandler(LoginNotInitiatedException.class)
    public ResponseEntity<ExceptionResponse> handleLoginNotInitiated(LoginNotInitiatedException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(toExceptionResponse(HttpStatus.BAD_REQUEST, ex.getMessage()));
    }

    private ExceptionResponse toExceptionResponse(HttpStatus status, String message) {
        return new ExceptionResponse(
                Instant.now(),
                status.value(),
                message
        );
    }

    private ValidationExceptionResponse toValidationExceptionResponse(Map<String, Set<String>> errors) {
        return new ValidationExceptionResponse(
                Instant.now(),
                HttpStatus.BAD_REQUEST.value(),
                errors
        );
    }
}
