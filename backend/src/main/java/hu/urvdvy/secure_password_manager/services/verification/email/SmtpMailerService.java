package hu.urvdvy.secure_password_manager.services.verification.email;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class SmtpMailerService implements MailerService {

    private final JavaMailSender mailSender;

    @Value("${spm.mail.enabled}")
    private boolean isEnabled;

    @Value("${spm.mail.from}")
    private String fromAddress;

    @Override
    public boolean isEnabled() {
        return isEnabled;
    }

    @Override
    public void send(
            String toAddress,
            String subject,
            String plainTextContent,
            String htmlContent)
            throws FailedMailingException {
        if (!isEnabled()) {
            throw new FailedMailingException("Mail service is not enabled.");
        }

        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true, "UTF-8");
            helper.setFrom(fromAddress);
            helper.setTo(toAddress);
            helper.setSubject(subject);
            helper.setText(plainTextContent, htmlContent);
            mailSender.send(message);
        } catch (MessagingException | MailException e) {
            throw new FailedMailingException("Failed to send verification code email.", e);
        }
    }
}
