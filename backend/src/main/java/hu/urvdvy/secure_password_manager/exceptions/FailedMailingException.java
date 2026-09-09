package hu.urvdvy.secure_password_manager.exceptions;

public class FailedMailingException extends RuntimeException {

    public FailedMailingException(Throwable cause) {
        super("Failed to send email.", cause);
    }
}
