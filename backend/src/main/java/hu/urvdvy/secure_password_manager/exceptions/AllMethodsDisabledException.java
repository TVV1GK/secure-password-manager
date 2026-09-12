package hu.urvdvy.secure_password_manager.exceptions;

public class AllMethodsDisabledException extends RuntimeException {

    public AllMethodsDisabledException(String message) {
        super(message);
    }
}
