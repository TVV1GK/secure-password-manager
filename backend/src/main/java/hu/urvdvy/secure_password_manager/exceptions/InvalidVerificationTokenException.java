package hu.urvdvy.secure_password_manager.exceptions;

public class InvalidVerificationTokenException extends RuntimeException {

    public InvalidVerificationTokenException() {
        super("Verification token is invalid or has expired.");
    }
}
