package hu.urvdvy.secure_password_manager.exceptions;

public class FailedMailingException extends RuntimeException {

    public FailedMailingException(String message) {
        super(message);
    }

    public FailedMailingException(String message, Throwable cause) {
        super(message, cause);
    }
}
