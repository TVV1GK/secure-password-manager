package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
public class SmtpVerificationMailer implements VerificationMailer {

    private final JavaMailSender mailSender;

    @Value("${spm.mail.from}")
    private String fromAddress;

    @Value("${spm.mail.verification-base-url}")
    private String verificationBaseUrl;

    @Value("${spm.mail.verification-token-ttl}")
    private long tokenTtl;

    @Override
    public void sendVerificationEmail(String toEmail, String token) {
        String verificationLink = buildVerificationLink(token);
        long tokenTtlMinutes = TimeUnit.MILLISECONDS.toMinutes(tokenTtl);

        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true, "UTF-8");
            helper.setFrom(fromAddress);
            helper.setTo(toEmail);
            helper.setSubject("Confirm Your Email Address");
            helper.setText(
                    VerificationEmailTemplate.plainText(verificationLink, tokenTtlMinutes),
                    VerificationEmailTemplate.html(verificationLink, tokenTtlMinutes)
            );
            mailSender.send(message);
        } catch (MessagingException | MailException _) {
            throw new FailedMailingException();
        }
    }

    private String buildVerificationLink(String rawToken) {
        String encodedToken = URLEncoder.encode(rawToken, StandardCharsets.UTF_8);
        String separator = verificationBaseUrl.contains("?") ? "&" : "?";
        return verificationBaseUrl + separator + "token=" + encodedToken;
    }
}
