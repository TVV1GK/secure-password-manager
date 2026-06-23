package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.dtos.registration.RegisterRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.PendingRegistration;
import hu.urvdvy.secure_password_manager.exceptions.InvalidVerificationTokenException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.repositories.PendingRegistrationRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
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
    public void register(RegisterRequest request) {

        pendingRegistrationRepository.deleteByEmail(request.email());
        pendingRegistrationRepository.flush();

        String rawToken = verificationTokenService.generateToken();
        String tokenHash = verificationTokenService.hashToken(rawToken);

        PendingRegistration pending = PendingRegistration.builder()
                .email(request.email())
                .srpSalt(request.salt())
                .srpVerifier(request.verifier())
                .tokenHash(tokenHash)
                .expiresAt(Instant.now().plus(tokenTtl, ChronoUnit.MILLIS))
                .build();
        pendingRegistrationRepository.save(pending);

        verificationMailer.sendVerificationEmail(request.email(), rawToken);
    }

    @Transactional
    public VerifyEmailResponse verifyEmail(VerifyEmailRequest request) {

        String tokenHash = verificationTokenService.hashToken(request.token());
        PendingRegistration pending = pendingRegistrationRepository.findByTokenHash(tokenHash)
                .orElseThrow(InvalidVerificationTokenException::new);

        if (pending.getExpiresAt().isBefore(Instant.now())) {
            pendingRegistrationRepository.delete(pending);
            pendingRegistrationRepository.flush();
            throw new InvalidVerificationTokenException();
        }

        pendingRegistrationRepository.delete(pending);

        boolean accountCreated = false;
        if (!accountRepository.existsByEmail(pending.getEmail())) {
            try {
                Account account = Account.builder()
                        .email(pending.getEmail())
                        .srpSalt(pending.getSrpSalt())
                        .srpVerifier(pending.getSrpVerifier())
                        .build();
                accountRepository.saveAndFlush(account);
                accountCreated = true;
            } catch (DataIntegrityViolationException _) { }
        }

        return new VerifyEmailResponse(pending.getEmail(), accountCreated);
    }

    @Transactional
    @Scheduled(fixedDelayString = "${spm.mail.delete-expired-tokens-delay}")
    protected void deleteExpiredTokens() {
        pendingRegistrationRepository.deleteAllByExpiresAtBefore(Instant.now());
    }
}
