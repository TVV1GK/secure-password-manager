package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.dtos.registration.RegisterRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailResponse;

public interface RegistrationService {

    void register(RegisterRequest request);

    VerifyEmailResponse verifyEmail(VerifyEmailRequest request);
}
