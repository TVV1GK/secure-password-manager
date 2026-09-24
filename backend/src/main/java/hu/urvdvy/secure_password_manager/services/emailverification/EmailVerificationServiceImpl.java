package hu.urvdvy.secure_password_manager.services.emailverification;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.apache.commons.lang3.StringUtils.isBlank;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.properties.EmailVerificationProperties;
import hu.urvdvy.secure_password_manager.configurations.scheduling.Scheduling;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationCode;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.EmailVerificationCodeCooldownException;
import hu.urvdvy.secure_password_manager.exceptions.EmailVerificationRequiredException;
import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;
import hu.urvdvy.secure_password_manager.exceptions.NoRollbackApiException;
import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationCodeRepository;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationTokenRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.mail.MailerService;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class EmailVerificationServiceImpl implements EmailVerificationService, Scheduling {

    private static final int TOKEN_BYTES = 32;
    private static final String CODE_CHARSET = "0123456789";
    private static final int CODE_LENGTH = 6;
    private static final String EMAIL_VERIFICATION_CODE_TEMPLATE_NAME = "email-verification-code";

    private final EmailVerificationTokenRepository emailVerificationTokenRepository;
    private final EmailVerificationCodeRepository emailVerificationCodeRepository;
    private final SessionResolver sessionResolver;
    private final MailerService mailerService;
    private final SecretGeneratorService secretGeneratorService;
    private final LocalizationService ls;
    private final EmailVerificationProperties emailVerificationProperties;

    @Override
    @Transactional(noRollbackFor = { EmailVerificationRequiredException.class }, propagation = Propagation.REQUIRES_NEW)
    public void require(String email, EmailVerificationPurpose purpose) {
        if (!isEnabled()) {
            return;
        }

        String rawToken = sessionResolver.getRequest().getHeader(TOKEN_HEADER);
        if (isBlank(rawToken)) {
            IssuedToken issuedToken = issueToken(email, purpose);
            sendCode(issuedToken.token());
            throw new EmailVerificationRequiredException(
                    ls.t("error.emailVerification.required"), issuedToken.rawToken());
        }

        requireConsume(email, purpose);
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void requireConsume(String email, EmailVerificationPurpose purpose) {
        if (!isEnabled()) {
            return;
        }

        String rawToken = sessionResolver.getRequest().getHeader(TOKEN_HEADER);
        if (isBlank(rawToken)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.token.missing"));
        }

        EmailVerificationToken token = requireUsableToken(rawToken);
        if (!token.getEmail().equals(email)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.token.differentEmail"));
        }
        if (token.getPurpose() != purpose) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.token.differentPurpose"));
        }
        if (!token.isVerified()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.notVerified"));
        }

        emailVerificationTokenRepository.delete(token);
    }

    @Override
    @Transactional
    public IssuedToken issueToken(String email, EmailVerificationPurpose purpose) {
        checkMailerServiceIsEnabled();

        HttpSession session = sessionResolver.getSession();
        String rawToken = secretGeneratorService.generateEncodedSecret(TOKEN_BYTES);
        EmailVerificationToken token = EmailVerificationToken.builder()
                .email(email)
                .purpose(purpose)
                .tokenHash(secretGeneratorService.hash(rawToken))
                .sessionId(session.getId())
                .expiresAt(Instant.now().plus(emailVerificationProperties.tokenTtl()))
                .build();

        return new IssuedToken(emailVerificationTokenRepository.save(token), rawToken);
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void requestCode(String rawToken) {
        checkMailerServiceIsEnabled();

        EmailVerificationToken token = requireUsableToken(rawToken);

        if (token.isVerified()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.alreadyVerified"));
        }

        sendCode(token);
    }

    @Override
    @Transactional(noRollbackFor = { NoRollbackApiException.class }, propagation = Propagation.REQUIRES_NEW)
    public void verify(String rawToken, String code) {
        checkMailerServiceIsEnabled();

        EmailVerificationToken token = requireUsableToken(rawToken);

        if (token.isVerified()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.alreadyVerified"));
        }

        boolean codeExists = emailVerificationCodeRepository.existsByEmailAndCodeHashAndExpiresAtAfter(
                token.getEmail(), secretGeneratorService.hashKeyed(code), Instant.now());
        if (!codeExists) {
            throw registerWrongCode(token);
        }
        emailVerificationCodeRepository.deleteAllByEmail(token.getEmail());

        token.setVerified(true);
        emailVerificationTokenRepository.save(token);
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public List<EmailVerificationToken> updateAllBySessionId(String oldSessionId, String newSessionId) {
        List<EmailVerificationToken> tokens = emailVerificationTokenRepository.findAllBySessionId(oldSessionId);
        tokens.forEach(token -> token.setSessionId(newSessionId));
        return emailVerificationTokenRepository.saveAll(tokens);
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void deleteAllBySessionId(String sessionId) {
        emailVerificationTokenRepository.deleteAllBySessionId(sessionId);
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void deleteAllBySessionIdAndPurpose(String sessionId, EmailVerificationPurpose purpose) {
        emailVerificationTokenRepository.deleteAllBySessionIdAndPurpose(sessionId, purpose);
    }

    @Override
    public boolean isEnabled() {
        return mailerService.isEnabled();
    }

    @Override
    @Transactional
    public void scheduledTask() {
        Instant now = Instant.now();
        emailVerificationCodeRepository.deleteAllByExpiresAtBefore(now);
        emailVerificationTokenRepository.deleteAllByExpiresAtBefore(now);
    }

    @Override
    public Duration interval() {
        return emailVerificationProperties.cleanupInterval();
    }

    private void checkMailerServiceIsEnabled() {
        if (!isEnabled()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, ls.t("error.emailVerification.serviceUnavailable"));
        }
    }

    private void sendCode(EmailVerificationToken token) {
        Instant now = Instant.now();
        EmailVerificationCode existingCode = emailVerificationCodeRepository
                .findFirstByEmailAndExpiresAtAfterOrderByCreatedAtDesc(token.getEmail(), now)
                .orElse(null);

        if (existingCode != null) {
            Duration elapsed = Duration.between(existingCode.getCreatedAt(), now);
            Duration cooldown = emailVerificationProperties.codeCooldown();
            if (elapsed.compareTo(cooldown) < 0) {
                Duration retryAfter = cooldown.minus(elapsed);
                throw new EmailVerificationCodeCooldownException(
                        ls.t("error.emailVerification.code.cooldown", retryAfter), retryAfter);
            }
        }

        String code = secretGeneratorService.generateRandomString(CODE_LENGTH, CODE_CHARSET);
        EmailVerificationCode newCode = EmailVerificationCode.builder()
                .email(token.getEmail())
                .codeHash(secretGeneratorService.hashKeyed(code))
                .expiresAt(now.plus(emailVerificationProperties.codeTtl()))
                .build();
        emailVerificationCodeRepository.save(newCode);
        String codeTtlHumanReadable = ls.convertDurationToHumanReadable(
                emailVerificationProperties.codeTtl(), LocalizationService.RoundDurationUnit.MINUTE);

        try {
            mailerService.sendTemplate(
                    token.getEmail(),
                    ls.t("email.verification.code.subject"),
                    EMAIL_VERIFICATION_CODE_TEMPLATE_NAME,
                    Map.of(
                            "code", code,
                            "codeTtlInMinutes", codeTtlHumanReadable));
        } catch (FailedMailingException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                    ls.t("error.emailVerification.code.sendingFailed"), e);
        }
    }

    private EmailVerificationToken requireUsableToken(String rawToken) {
        HttpSession session = sessionResolver.getSession();
        EmailVerificationToken token = emailVerificationTokenRepository
                .findByTokenHashAndExpiresAtAfter(secretGeneratorService.hash(rawToken), Instant.now())
                .orElseThrow(() -> new ApiException(
                        HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.token.invalidOrExpired")));

        if (!token.getSessionId().equals(session.getId())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.emailVerification.token.differentSession"));
        }

        return token;
    }

    private NoRollbackApiException registerWrongCode(EmailVerificationToken token) {
        int attempts = token.getAttempts() + 1;

        if (attempts >= emailVerificationProperties.tokenMaxAttempts()) {
            emailVerificationTokenRepository.delete(token);
            return new NoRollbackApiException(HttpStatus.TOO_MANY_REQUESTS,
                    ls.t("error.emailVerification.code.tooManyAttempts"));
        }

        token.setAttempts(attempts);
        emailVerificationTokenRepository.save(token);
        return new NoRollbackApiException(HttpStatus.BAD_REQUEST,
                ls.t("error.emailVerification.code.invalidOrExpired"));
    }

    public record IssuedToken(

            EmailVerificationToken token,
            String rawToken) {
    }
}
