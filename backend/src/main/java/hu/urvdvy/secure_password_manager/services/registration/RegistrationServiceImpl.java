package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.entities.PendingRegistration;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.repositories.PendingRegistrationRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
@RequiredArgsConstructor
public class RegistrationServiceImpl implements RegistrationService {

    private final PendingRegistrationRepository pendingRegistrationRepository;
    private final AccountRepository accountRepository;
    private final VerificationTokenService verificationTokenService;
    private final VerificationMailer verificationMailer;

    @Value("${spm.mail.verification-token-ttl}")
    private long tokenTtl;

    @Transactional
    public void register(String email, String salt, String verifier) {
        email = normalizeInput(email, true);
        salt = normalizeInput(salt, false);
        verifier = normalizeInput(verifier, false);

        pendingRegistrationRepository.deleteByEmail(email);
        pendingRegistrationRepository.flush();

        String rawToken = verificationTokenService.generateToken();
        String tokenHash = verificationTokenService.hashToken(rawToken);

        PendingRegistration pending = PendingRegistration.builder()
                .email(email)
                .srpSalt(salt)
                .srpVerifier(verifier)
                .tokenHash(tokenHash)
                .expiresAt(Instant.now().plus(tokenTtl, ChronoUnit.MILLIS))
                .build();
        pendingRegistrationRepository.save(pending);

        verificationMailer.sendVerificationEmail(email, rawToken);
    }

    @Transactional
    @Scheduled(fixedDelayString = "${spm.mail.delete-expired-tokens-delay}")
    protected void deleteExpiredTokens() {
        pendingRegistrationRepository.deleteAllByExpiresAtBefore(Instant.now());
    }

    private String normalizeInput(String input, boolean lowercase) {
        input = input.trim();
        return lowercase ? input.toLowerCase() : input;
    }
}
