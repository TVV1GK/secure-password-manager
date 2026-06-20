package hu.urvdvy.secure_password_manager.services.registration;

import org.springframework.stereotype.Service;

@Service
public interface RegistrationService {

    void register(String email, String salt, String verifier);
}
