package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.entities.Account;

public interface RegistrationService {

    String requestSignedModulus();

    Account register(String email, String salt, String verifier);
}
