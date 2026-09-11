package hu.urvdvy.secure_password_manager.services.verification.email;

import java.util.concurrent.TimeUnit;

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
public class SmtpEmailCodeMailerService implements EmailCodeMailerService {

    private final JavaMailSender mailSender;

    @Value("${spm.mail.enabled}")
    private boolean isEnabled;

    @Value("${spm.mail.from}")
    private String fromAddress;

    @Value("${spm.verification.code-ttl}")
    private long codeTtl;

    @Override
    public boolean isEnabled() {
        return isEnabled;
    }

    @Override
    public void sendCode(String toEmail, String code) throws FailedMailingException {
        if (!isEnabled()) {
            throw new FailedMailingException("Mail service is not enabled.");
        }

        long codeTtlMinutes = TimeUnit.MILLISECONDS.toMinutes(codeTtl);

        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true, "UTF-8");
            helper.setFrom(fromAddress);
            helper.setTo(toEmail);
            helper.setSubject("Your verification code");
            helper.setText(
                    EmailCodeTemplate.plainText(code, codeTtlMinutes),
                    EmailCodeTemplate.html(code, codeTtlMinutes));
            mailSender.send(message);
        } catch (MessagingException | MailException e) {
            throw new FailedMailingException("Failed to send verification code email.", e);
        }
    }
}
