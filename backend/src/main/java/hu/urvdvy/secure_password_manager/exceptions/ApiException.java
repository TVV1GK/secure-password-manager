package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import lombok.Getter;

@Getter
public class ApiException extends RuntimeException {

    private final HttpStatus status;

    public ApiException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public ApiException(HttpStatus status, String messageCode, Throwable cause) {
        super(messageCode, cause);
        this.status = status;
    }

    public HttpHeaders getHeaders() {
        return HttpHeaders.EMPTY;
    }

    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new ApiExceptionResponse(timestamp, status.value(), getMessage(), cause);
    }
}
