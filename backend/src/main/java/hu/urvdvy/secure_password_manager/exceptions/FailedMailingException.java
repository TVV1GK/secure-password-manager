package hu.urvdvy.secure_password_manager.exceptions;

public class FailedMailingException extends RuntimeException {

    public FailedMailingException() {
        super("Failed to send email.");
    }
}
