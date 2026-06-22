package hu.urvdvy.secure_password_manager.services.registration;

public interface VerificationMailer {

    void sendVerificationEmail(String toEmail, String token);
}
