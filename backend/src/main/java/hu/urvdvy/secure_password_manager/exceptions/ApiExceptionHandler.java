package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import org.springframework.core.env.Environment;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.validation.ConstraintViolationException;
import lombok.RequiredArgsConstructor;

@RestControllerAdvice
@RequiredArgsConstructor
public class ApiExceptionHandler {

    private final Environment environment;
    private final LocalizationService ls;

    @ExceptionHandler(ApiException.class)
    public ResponseEntity<Object> handleApiException(ApiException ex) {
        return ResponseEntity.status(ex.getStatusCode().value())
                .headers(ex.getHeaders())
                .body(ex.toResponseBody(Instant.now(), isProfileDev() ? ex.getCause() : null));
    }

    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<Object> handleValidation(DataAccessException ex) {
        return handleApiException(
                new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"), ex));
    }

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

    private boolean isProfileDev() {
        return environment.matchesProfiles("dev");
    }

    private ValidationExceptionResponse toValidationExceptionResponse(Map<String, Set<String>> errors) {
        return new ValidationExceptionResponse(
                Instant.now(),
                HttpStatus.BAD_REQUEST.value(),
                errors);
    }
}
