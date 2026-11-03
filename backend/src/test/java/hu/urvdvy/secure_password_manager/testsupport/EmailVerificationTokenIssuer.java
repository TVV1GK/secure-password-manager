package hu.urvdvy.secure_password_manager.testsupport;

import java.time.Instant;
import java.util.List;

import org.springframework.boot.test.context.TestComponent;
import org.springframework.transaction.support.TransactionTemplate;

import hu.urvdvy.secure_password_manager.configurations.properties.EmailVerificationProperties;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationCode;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationCodeRepository;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationTokenRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import lombok.RequiredArgsConstructor;

@TestComponent
@RequiredArgsConstructor
public class EmailVerificationTokenIssuer {

    private final EmailVerificationTokenRepository emailVerificationTokenRepository;
    private final EmailVerificationCodeRepository emailVerificationCodeRepository;
    private final SecretGeneratorService secretGeneratorService;
    private final EmailVerificationProperties emailVerificationProperties;
    private final TransactionTemplate transactionTemplate;

    public String issueToken(String sessionId, String email, EmailVerificationPurpose purpose, boolean verified) {
        String rawToken = secretGeneratorService.generateEncodedSecret(EmailVerificationService.TOKEN_BYTES);

        emailVerificationTokenRepository.save(EmailVerificationToken.builder()
                .email(email)
                .purpose(purpose)
                .tokenHash(secretGeneratorService.hash(rawToken))
                .sessionId(sessionId)
                .isVerified(verified)
                .expiresAt(Instant.now().plus(emailVerificationProperties.tokenTtl()))
                .build());

        return rawToken;
    }

    public void issueCode(String email, String code) {
        emailVerificationCodeRepository.save(EmailVerificationCode.builder()
                .email(email)
                .codeHash(secretGeneratorService.hashKeyed(code))
                .expiresAt(Instant.now().plus(emailVerificationProperties.codeTtl()))
                .build());
    }

    public List<EmailVerificationToken> tokensOfSession(String sessionId) {
        return emailVerificationTokenRepository.findAllBySessionId(sessionId);
    }

    public boolean isVerified(String rawToken) {
        return transactionTemplate.execute(_ -> emailVerificationTokenRepository
                .findByTokenHashAndExpiresAtAfter(hashOf(rawToken), Instant.now())
                .orElseThrow()
                .isVerified());
    }

    public String hashOf(String rawToken) {
        return secretGeneratorService.hash(rawToken);
    }
}
