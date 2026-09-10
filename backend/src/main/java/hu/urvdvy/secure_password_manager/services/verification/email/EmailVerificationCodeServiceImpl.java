package hu.urvdvy.secure_password_manager.services.verification.email;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;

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
import hu.urvdvy.secure_password_manager.services.verification.VerificationTokenService;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class EmailVerificationCodeServiceImpl implements EmailVerificationCodeService {

    private static final String CODE_HASH_ALGORITHM = "SHA-256";
    private static final String CODE_CHARSET = "0123456789";
    private static final int CODE_LENGTH = 6;

    private final EmailVerifierService emailVerifierService;
    private final EmailVerificationCodeRepository emailVerificationCodeRepository;
    private final EmailVerificationPropertyRepository emailVerificationPropertyRepository;
    private final VerificationTokenService verificationTokenService;
    private final EmailCodeMailerService emailCodeMailer;
    private final SecureRandom secureRandom = new SecureRandom();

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
            throw new ApiException(HttpStatus.BAD_REQUEST, "Verification token or method is invalid.", e);
        }
        if (tokenMethod == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Verification token has expired.");
        }
        if (tokenMethod.isVerified()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Email has already been verified.");
        }

        String email = emailVerificationPropertyRepository.findByVerificationTokenMethod(tokenMethod)
                .map(properties -> properties.getEmail())
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                        "Email verification properties not found."));

        List<EmailVerificationCode> existingCodes = emailVerificationCodeRepository
                .findAllByEmailOrderByCreatedAtDesc(email);

        if (!existingCodes.isEmpty()) {
            long elapsed = Duration.between(existingCodes.getFirst().getCreatedAt(), Instant.now()).toMillis();
            if (elapsed < codeCooldown) {
                throw new EmailVerificationCodeCooldownException(codeCooldown - elapsed);
            }
        }

        String code = generateCode();
        EmailVerificationCode newCode = EmailVerificationCode.builder()
                .email(email)
                .codeHash(hashCode(code))
                .expiresAt(Instant.now().plus(codeTtl, ChronoUnit.MILLIS))
                .build();
        EmailVerificationCode savedCode = emailVerificationCodeRepository.save(newCode);

        try {
            emailCodeMailer.sendCode(email, code);
        } catch (FailedMailingException e) {
            // TODO: Check whether rollback would do the deletion
            emailVerificationCodeRepository.delete(savedCode);
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to send verification code email.", e);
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
            throw new ApiException(HttpStatus.BAD_REQUEST, "Verification token or method is invalid.", e);
        }
        if (tokenMethod == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Verification token has expired.");
        }
        if (tokenMethod.isVerified()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Email has already been verified.");
        }

        String email = emailVerificationPropertyRepository.findByVerificationTokenMethod(tokenMethod)
                .map(properties -> properties.getEmail())
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                        "Email verification properties not found."));

        boolean codeMatches = emailVerificationCodeRepository.findAllByEmailOrderByCreatedAtDesc(email)
                .stream()
                .anyMatch(candidate -> candidate.getExpiresAt().isAfter(Instant.now())
                        && hashCode(code).equals(candidate.getCodeHash()));

        if (!codeMatches) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid or expired verification code.");
        }

        emailVerificationCodeRepository.deleteAllByEmail(email);

        VerificationTokenMethod verifiedTokenMethod;
        try {
            verifiedTokenMethod = verificationTokenService.markVerified(rawToken, EmailVerifierService.METHOD_NAME);
        } catch (EntityNotFoundException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Verification token or method is invalid.", e);
        }
        if (verifiedTokenMethod == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Verification token has expired.");
        }
    }

    @Scheduled(fixedDelayString = "${spm.verification.cleanup-delay}")
    @Transactional
    public void deleteExpiredCodes() {
        if (emailCodeMailer.isEnabled()) {
            Instant now = Instant.now();
            emailVerificationCodeRepository.deleteAllByExpiresAtBefore(now);
        }
    }

    private void checkServiceEnabled() {
        if (!emailVerifierService.isEnabled()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "Email verification service is not enabled.");
        }
    }

    private String generateCode() {
        StringBuilder code = new StringBuilder(CODE_LENGTH);
        for (int i = 0; i < CODE_LENGTH; i++) {
            code.append(CODE_CHARSET.charAt(secureRandom.nextInt(CODE_CHARSET.length())));
        }
        return code.toString();
    }

    private String hashCode(String code) {
        try {
            MessageDigest digester = MessageDigest.getInstance(CODE_HASH_ALGORITHM);
            byte[] hash = digester.digest(code.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                    CODE_HASH_ALGORITHM + " algorithm not available.", e);
        }
    }
}
