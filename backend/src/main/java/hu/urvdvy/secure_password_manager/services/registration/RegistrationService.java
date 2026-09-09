package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.dtos.registration.RegistrationRequest;
import hu.urvdvy.secure_password_manager.entities.Account;

public interface RegistrationService {

    String requestSignedModulus();

    Account register(RegistrationRequest request);
}
