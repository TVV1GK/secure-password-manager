package hu.urvdvy.secure_password_manager.services.verification.email;

import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;

public interface MailerService {

    boolean isEnabled();

    void send(
            String toEmail,
            String subject,
            String plainTextContent,
            String htmlContent)
            throws FailedMailingException;
}
