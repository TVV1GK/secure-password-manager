package hu.urvdvy.secure_password_manager.exceptions;

import org.springframework.http.HttpStatus;

public class NoRollbackApiException extends ApiException {

    public NoRollbackApiException(HttpStatus status, String reason) {
        super(status, reason);
    }

    public NoRollbackApiException(HttpStatus status, String reason, Throwable cause) {
        super(status, reason, cause);
    }
}
