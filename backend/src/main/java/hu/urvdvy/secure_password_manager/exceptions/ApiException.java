package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;

public class ApiException extends ResponseStatusException {

    public ApiException(HttpStatus status, String message) {
        super(status, message);
    }

    public ApiException(HttpStatus status, String message, Throwable cause) {
        super(status, message, cause);
    }

    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new ApiExceptionResponse(timestamp, getStatusCode().value(), getMessage(), cause);
    }
}
