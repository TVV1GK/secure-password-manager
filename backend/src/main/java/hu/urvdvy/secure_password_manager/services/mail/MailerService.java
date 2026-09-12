package hu.urvdvy.secure_password_manager.services.mail;

import java.util.Map;

import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;

public interface MailerService {

    boolean isEnabled();

    void send(
            String toEmail,
            String subject,
            String plainTextContent,
            String htmlContent)
            throws FailedMailingException;

    void sendTemplate(
            String toEmail,
            String subject,
            String templateName,
            Map<String, Object> model)
            throws FailedMailingException;
}
