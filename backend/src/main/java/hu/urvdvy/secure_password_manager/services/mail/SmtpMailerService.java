package hu.urvdvy.secure_password_manager.services.mail;

import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;
import hu.urvdvy.secure_password_manager.services.mail.template.TemplateRendererService;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class SmtpMailerService implements MailerService {

    private static final String PLAIN_TEXT_TEMPLATE_PATH = "plain-text/";
    private static final String PLAIN_TEXT_TEMPLATE_EXTENSION = ".ftl";
    private static final String HTML_TEMPLATE_PATH = "html/";
    private static final String HTML_TEMPLATE_EXTENSION = ".ftl";

    private final JavaMailSender mailSender;
    private final TemplateRendererService templateRendererService;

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

    @Override
    public void sendTemplate(
            String toAddress,
            String subject,
            String templateName,
            Map<String, Object> model)
            throws FailedMailingException {
        if (!isEnabled()) {
            throw new FailedMailingException("Mail service is not enabled.");
        }

        String plainTextTemplatePath = PLAIN_TEXT_TEMPLATE_PATH + templateName + PLAIN_TEXT_TEMPLATE_EXTENSION;
        String htmlTemplatePath = HTML_TEMPLATE_PATH + templateName + HTML_TEMPLATE_EXTENSION;
        send(
                toAddress,
                subject,
                templateRendererService.render(plainTextTemplatePath, model),
                templateRendererService.render(htmlTemplatePath, model));
    }
}
