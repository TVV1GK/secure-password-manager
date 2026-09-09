package hu.urvdvy.secure_password_manager.services.verification.email;

import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;

public interface EmailCodeMailerService {

    void sendCode(String toEmail, String code) throws FailedMailingException;
}
