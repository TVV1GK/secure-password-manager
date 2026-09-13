package hu.urvdvy.secure_password_manager.services.verification.email.code;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationCode;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationCodeProperties;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.EmailVerificationCodeCooldownException;
import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationCodeRepository;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationPropertyRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.mail.MailerService;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import hu.urvdvy.secure_password_manager.services.verification.VerificationTokenService;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class EmailVerificationCodeServiceImpl extends EmailVerificationCodeService {

    private static final String CODE_CHARSET = "0123456789";
    private static final int CODE_LENGTH = 6;
    private static final String EMAIL_VERIFICATION_CODE_TEMPLATE_NAME = "email-verification-code";

    private final EmailVerificationCodeRepository emailVerificationCodeRepository;
    private final EmailVerificationPropertyRepository emailVerificationPropertyRepository;
    private final VerificationTokenService verificationTokenService;
    private final MailerService mailerService;
    private final SecretGeneratorService secretGeneratorService;
    private final LocalizationService ls;

    @Value("${spm.verification.code-ttl}")
    private long codeTtl;

    @Value("${spm.verification.code-cooldown}")
    private long codeCooldown;

    // EmailVerificationCodeService methods

    @Override
    @Transactional
    public void requestCode(String rawToken) {
        checkServiceEnabled();

        VerificationTokenMethod tokenMethod;
        try {
            tokenMethod = verificationTokenService.requireNonExpiredTokenMethod(rawToken, METHOD_NAME);
        } catch (EntityNotFoundException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    ls.t("error.verification.token.invalidOrNotIssuedForMethod"), e);
        }
        if (tokenMethod == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.expired"));
        }
        if (tokenMethod.isVerified()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.email.alreadyVerified"));
        }

        String email = emailVerificationPropertyRepository.findByVerificationTokenMethod(tokenMethod)
                .map(properties -> properties.getEmail())
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected")));

        Instant now = Instant.now();
        EmailVerificationCode existingCode = emailVerificationCodeRepository
                .findFirstByEmailAndExpiresAtAfterOrderByCreatedAtDesc(email, now)
                .orElse(null);

        if (existingCode != null) {
            long elapsed = Duration.between(existingCode.getCreatedAt(), now).toMillis();
            if (elapsed < codeCooldown) {
                long retryAfterMilliseconds = codeCooldown - elapsed;
                long retryAfterSeconds = Math.max(1L, (retryAfterMilliseconds + 999L) / 1000L);
                throw new EmailVerificationCodeCooldownException(
                        ls.t("error.verification.email.code.cooldown", retryAfterSeconds), retryAfterMilliseconds);
            }
        }

        String code = secretGeneratorService.generateRandomString(CODE_LENGTH, CODE_CHARSET);
        EmailVerificationCode newCode = EmailVerificationCode.builder()
                .email(email)
                .codeHash(secretGeneratorService.hash(code))
                .expiresAt(now.plus(codeTtl, ChronoUnit.MILLIS))
                .build();
        EmailVerificationCode savedCode = emailVerificationCodeRepository.save(newCode);

        try {
            Map<String, Object> templateModel = Map.of(
                    "code", code,
                    "codeTtlInMinutes", Duration.ofMillis(codeTtl).toMinutes());
            mailerService.sendTemplate(
                    email,
                    ls.t("email.verification.code.subject"),
                    EMAIL_VERIFICATION_CODE_TEMPLATE_NAME,
                    templateModel);
        } catch (FailedMailingException e) {
            // TODO: Check whether rollback would do the deletion
            emailVerificationCodeRepository.delete(savedCode);
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                    ls.t("error.verification.email.code.sendingFailed"), e);
        }
    }

    @Override
    @Transactional
    public void validateCode(String rawToken, String code) {
        checkServiceEnabled();

        VerificationTokenMethod tokenMethod;
        try {
            tokenMethod = verificationTokenService.requireNonExpiredTokenMethod(rawToken, METHOD_NAME);
        } catch (EntityNotFoundException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    ls.t("error.verification.token.invalidOrNotIssuedForMethod"), e);
        }
        if (tokenMethod == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.expired"));
        }
        if (tokenMethod.isVerified()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.email.alreadyVerified"));
        }

        String email = emailVerificationPropertyRepository.findByVerificationTokenMethod(tokenMethod)
                .map(properties -> properties.getEmail())
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected")));

        Instant now = Instant.now();
        boolean codeMatches = emailVerificationCodeRepository
                .findAllByEmailAndExpiresAtAfterOrderByCreatedAtDesc(email, now)
                .stream()
                .anyMatch(candidate -> secretGeneratorService.hashMatches(code, candidate.getCodeHash()));

        if (!codeMatches) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.email.code.invalidOrExpired"));
        }

        emailVerificationCodeRepository.deleteAllByEmail(email);

        VerificationTokenMethod verifiedTokenMethod;
        try {
            verifiedTokenMethod = verificationTokenService.markVerified(rawToken, METHOD_NAME);
        } catch (EntityNotFoundException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"), e);
        }
        if (verifiedTokenMethod == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.expired"));
        }
    }

    // HumanVerificationMethod methods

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
    public void onTokenMethodCreation(
            VerificationTokenMethod tokenMethod,
            EmailVerificationCodeProperties properties) {
        checkServiceEnabled();

        properties.setVerificationTokenMethod(tokenMethod);
        emailVerificationPropertyRepository.save(properties);
    }

    @Override
    @Transactional(readOnly = true)
    public void onSuccessfulVerification(
            VerificationTokenMethod tokenMethod,
            EmailVerificationCodeProperties properties) {
        checkServiceEnabled();

        String tokenEmail = emailVerificationPropertyRepository.findByVerificationTokenMethod(tokenMethod)
                .map(emailProperties -> emailProperties.getEmail())
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected")));
        String contextEmail = properties.getEmail();
        if (!Objects.equals(tokenEmail, contextEmail)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.email.mismatch"));
        }
    }

    @Scheduled(fixedDelayString = "${spm.verification.cleanup-delay}")
    @Transactional
    public void deleteExpiredCodes() {
        if (mailerService.isEnabled()) {
            Instant now = Instant.now();
            emailVerificationCodeRepository.deleteAllByExpiresAtBefore(now);
        }
    }

    private void checkServiceEnabled() {
        if (!isEnabled()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE,
                    ls.t("error.verification.email.code.serviceDisabled"));
        }
    }
}
