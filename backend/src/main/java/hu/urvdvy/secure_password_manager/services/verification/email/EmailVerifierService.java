package hu.urvdvy.secure_password_manager.services.verification.email;

import java.util.Objects;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationProperties;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationPropertyRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.mail.MailerService;
import hu.urvdvy.secure_password_manager.services.verification.HumanVerificationMethod;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class EmailVerifierService implements HumanVerificationMethod<EmailProperties> {

    public static final String METHOD_NAME = "email-verification";

    private final MailerService mailerService;
    private final EmailVerificationPropertyRepository emailVerificationPropertyRepository;
    private final LocalizationService ls;

    @Override
    public String getMethodName() {
        return METHOD_NAME;
    }

    @Override
    public boolean isEnabled() {
        return mailerService.isEnabled();
    }

    @Override
    @Transactional
    public void createVerificationEntry(VerificationTokenMethod tokenMethod, EmailProperties properties) {
        if (!isEnabled()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE,
                    ls.t("error.verification.email.serviceDisabled"));
        }

        EmailVerificationProperties emailProperties = EmailVerificationProperties.builder()
                .email(properties.email())
                .verificationTokenMethod(tokenMethod)
                .build();
        emailVerificationPropertyRepository.save(emailProperties);
    }

    @Override
    public void validateAfterVerification(VerificationTokenMethod tokenMethod, EmailProperties properties) {
        if (!isEnabled()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE,
                    ls.t("error.verification.email.serviceDisabled"));
        }

        String tokenEmail = emailVerificationPropertyRepository.findByVerificationTokenMethod(tokenMethod)
                .map(emailProperties -> emailProperties.getEmail())
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.server")));
        String contextEmail = properties.email();
        if (!Objects.equals(tokenEmail, contextEmail)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.email.mismatch"));
        }
    }
}
