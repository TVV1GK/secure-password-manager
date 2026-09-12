package hu.urvdvy.secure_password_manager.services.verification.email;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationCode;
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
public class EmailVerificationCodeServiceImpl implements EmailVerificationCodeService {

    private static final String CODE_CHARSET = "0123456789";
    private static final int CODE_LENGTH = 6;
    private static final String CODE_VERIFICATION_EMAIL_TEMPLATE_NAME = "code-verification";

    private final EmailVerifierService emailVerifierService;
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

    @Override
    @Transactional
    public void requestCode(String rawToken) {
        checkServiceEnabled();

        VerificationTokenMethod tokenMethod;
        try {
            tokenMethod = verificationTokenService.requireNonExpiredTokenMethod(
                    rawToken, EmailVerifierService.METHOD_NAME);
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
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.server")));

        List<EmailVerificationCode> existingCodes = emailVerificationCodeRepository
                .findAllByEmailOrderByCreatedAtDesc(email);

        if (!existingCodes.isEmpty()) {
            long elapsed = Duration.between(existingCodes.getFirst().getCreatedAt(), Instant.now()).toMillis();
            if (elapsed < codeCooldown) {
                throw new EmailVerificationCodeCooldownException(codeCooldown - elapsed, ls);
            }
        }

        String code = secretGeneratorService.generateRandomString(CODE_LENGTH, CODE_CHARSET);
        EmailVerificationCode newCode = EmailVerificationCode.builder()
                .email(email)
                .codeHash(secretGeneratorService.hash(code))
                .expiresAt(Instant.now().plus(codeTtl, ChronoUnit.MILLIS))
                .build();
        EmailVerificationCode savedCode = emailVerificationCodeRepository.save(newCode);

        try {
            Map<String, Object> templateModel = Map.of(
                    "code", code,
                    "codeTtlInMinutes", Duration.ofMillis(codeTtl).toMinutes());
            mailerService.sendTemplate(
                    email,
                    ls.t("email.code.subject"),
                    CODE_VERIFICATION_EMAIL_TEMPLATE_NAME,
                    templateModel);
        } catch (FailedMailingException e) {
            // TODO: Check whether rollback would do the deletion
            emailVerificationCodeRepository.delete(savedCode);
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                    ls.t("error.verification.email.codeSendingFailed"), e);
        }
    }

    @Override
    @Transactional
    public void validateCode(String rawToken, String code) {
        checkServiceEnabled();

        VerificationTokenMethod tokenMethod;
        try {
            tokenMethod = verificationTokenService.requireNonExpiredTokenMethod(
                    rawToken, EmailVerifierService.METHOD_NAME);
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
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.server")));

        boolean codeMatches = emailVerificationCodeRepository.findAllByEmailOrderByCreatedAtDesc(email)
                .stream()
                .anyMatch(candidate -> candidate.getExpiresAt().isAfter(Instant.now())
                        && secretGeneratorService.hashMatches(code, candidate.getCodeHash()));

        if (!codeMatches) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.email.codeInvalidOrExpired"));
        }

        emailVerificationCodeRepository.deleteAllByEmail(email);

        VerificationTokenMethod verifiedTokenMethod;
        try {
            verifiedTokenMethod = verificationTokenService.markVerified(rawToken, EmailVerifierService.METHOD_NAME);
        } catch (EntityNotFoundException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.server"), e);
        }
        if (verifiedTokenMethod == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.expired"));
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
        if (!emailVerifierService.isEnabled()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE,
                    ls.t("error.verification.email.serviceDisabled"));
        }
    }
}
