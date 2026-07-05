package hu.urvdvy.secure_password_manager.exceptions;

public class LoginNotInitiatedException extends RuntimeException {

    public LoginNotInitiatedException() {
        super("Login was not initiated or has expired.");
    }
}
