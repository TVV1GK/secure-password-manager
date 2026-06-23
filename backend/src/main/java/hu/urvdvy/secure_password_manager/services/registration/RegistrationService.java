package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailResponse;

public interface RegistrationService {

    void register(String email, String salt, String verifier);

    VerifyEmailResponse verifyEmail(String token);
}
