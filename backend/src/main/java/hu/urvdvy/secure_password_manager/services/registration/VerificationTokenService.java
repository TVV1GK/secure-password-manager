package hu.urvdvy.secure_password_manager.services.registration;

public interface VerificationTokenService {

    String generateToken();

    String hashToken(String rawToken);
}
