package hu.urvdvy.secure_password_manager.services.registration;

public interface RegistrationService {

    void register(String email, String salt, String verifier);
}
