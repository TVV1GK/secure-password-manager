package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.core.env.Environment;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.validation.ConstraintViolationException;
import lombok.RequiredArgsConstructor;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.exc.MismatchedInputException;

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
    public ResponseEntity<Object> handleDataAccessException(DataAccessException ex) {
        return handleApiException(
                new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"), ex));
    }

    @ExceptionHandler({ NoResourceFoundException.class, NoHandlerFoundException.class })
    public ResponseEntity<Object> handleUnknownEndpoint(Exception ex) {
        return handleApiException(
                new ApiException(HttpStatus.FORBIDDEN, ls.t("error.endpoint.forbidden"), ex));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Object> handleMethodNotAllowed(HttpRequestMethodNotSupportedException ex) {
        return handleApiException(
                new ApiException(HttpStatus.METHOD_NOT_ALLOWED, ls.t("error.endpoint.methodNotAllowed"), ex));
    }

    @ExceptionHandler(MissingServletRequestParameterException.class)
    public ResponseEntity<Object> handleMissingServletRequestParameter(MissingServletRequestParameterException ex) {
        Map<String, Set<String>> errors = new LinkedHashMap<>();

        errors.computeIfAbsent(ex.getParameterName(), _ -> new LinkedHashSet<>())
                .add(ls.t("error.endpoint.parameterRequired"));

        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(toValidationExceptionResponse(errors));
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

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Object> handleUnexpected(MethodArgumentTypeMismatchException ex) {
        Map<String, Set<String>> errors = new LinkedHashMap<>();

        errors.computeIfAbsent(ex.getParameter().getParameterName(), _ -> new LinkedHashSet<>())
                .add(buildTypeMismatchMessage(ex, ex.getRequiredType()));

        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(toValidationExceptionResponse(errors));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Object> handleNotReadable(HttpMessageNotReadableException ex) {
        if (ex.getCause() instanceof MismatchedInputException mie) {
            Map<String, Set<String>> errors = new LinkedHashMap<>();

            errors.computeIfAbsent(resolveFieldPath(mie), _ -> new LinkedHashSet<>())
                    .add(buildTypeMismatchMessage(mie, mie.getTargetType()));

            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(toValidationExceptionResponse(errors));
        }

        if (ex.getCause() instanceof JacksonException je) {
            return handleApiException(
                    new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.jsonParsing.malformedJson"), je));
        }

        return handleApiException(
                new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.jsonParsing.missingBody")));
    }

    private String resolveFieldPath(MismatchedInputException ex) {
        StringBuilder path = new StringBuilder();

        for (JacksonException.Reference ref : ex.getPath()) {
            if (ref.getPropertyName() != null) {
                if (!path.isEmpty()) {
                    path.append('.');
                }
                path.append(ref.getPropertyName());
            } else {
                path.append('[').append(ref.getIndex()).append(']');
            }
        }

        return path.isEmpty() ? "body" : path.toString();
    }

    private String buildTypeMismatchMessage(Exception exception, Class<?> targetType) {
        StringBuilder message = new StringBuilder(ls.t("error.jsonParsing.invalidType"));

        if (targetType == null) {
            return message.toString();
        }

        message.append(" ").append(ls.t("error.jsonParsing.expectedType")).append(" ");

        if (exception instanceof InvalidEnumLikeValueException iv) {
            String accepted = iv.getAcceptedValues().stream()
                    .map(v -> "'" + v + "'")
                    .collect(Collectors.joining(", "));
            return message.append("String (")
                    .append(ls.t("error.jsonParsing.acceptedValues"))
                    .append(" ")
                    .append(accepted)
                    .append(")")
                    .toString();
        }

        if (targetType.isEnum()) {
            String accepted = Arrays.stream(targetType.getEnumConstants())
                    .map(value -> "'" + value.toString() + "'")
                    .collect(Collectors.joining(", "));
            return message.append("String (")
                    .append(ls.t("error.jsonParsing.acceptedValues"))
                    .append(" ")
                    .append(accepted)
                    .append(")")
                    .toString();
        }

        if (UUID.class.isAssignableFrom(targetType)) {
            return message.append("UUID string").toString();
        }

        if (CharSequence.class.isAssignableFrom(targetType)) {
            return message.append("String").toString();
        }

        if (Number.class.isAssignableFrom(targetType) || isPrimitiveNumber(targetType)) {
            return message.append("Number").toString();
        }

        if (targetType == Boolean.class || targetType == boolean.class) {
            return message.append("Boolean").toString();
        }

        if (targetType.isArray() || Collection.class.isAssignableFrom(targetType)) {
            return message.append("Array").toString();
        }

        return message.append("Object").toString();
    }

    private boolean isPrimitiveNumber(Class<?> type) {
        return type == int.class || type == long.class || type == double.class
                || type == float.class || type == short.class || type == byte.class;
    }

    private boolean isProfileDev() {
        return environment.matchesProfiles(ProfileValidator.PROFILE_DEV);
    }

    private ValidationExceptionResponse toValidationExceptionResponse(Map<String, Set<String>> errors) {
        return new ValidationExceptionResponse(
                Instant.now(),
                HttpStatus.BAD_REQUEST.value(),
                errors);
    }
}
