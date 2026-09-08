package hu.urvdvy.secure_password_manager.services.registration;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.dtos.registration.RegisterRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.PendingRegistration;
import hu.urvdvy.secure_password_manager.exceptions.FailedMailingException;
import hu.urvdvy.secure_password_manager.exceptions.InvalidVerificationTokenException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.repositories.PendingRegistrationRepository;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class RegistrationServiceImpl implements RegistrationService {

    private final PendingRegistrationRepository pendingRegistrationRepository;
    private final AccountRepository accountRepository;
    private final VerificationTokenService verificationTokenService;
    private final VerificationMailer verificationMailer;

    @Value("${spm.mail.verification-token-ttl}")
    private long tokenTtl;

    @Override
    @Transactional
    public void register(RegisterRequest request) {

        String rawToken = verificationTokenService.generateToken();
        String tokenHash = verificationTokenService.hashToken(rawToken);

        try {
            pendingRegistrationRepository.upsertByEmail(
                    request.email(),
                    request.salt(),
                    request.verifier(),
                    tokenHash,
                    Instant.now().plus(tokenTtl, ChronoUnit.MILLIS)
            );

            verificationMailer.sendVerificationEmail(request.email(), rawToken);
        } catch (OptimisticLockingFailureException | DataIntegrityViolationException _) {
            throw new FailedMailingException();
        }
    }

    @Override
    @Transactional
    public VerifyEmailResponse verifyEmail(VerifyEmailRequest request) {

        String tokenHash = verificationTokenService.hashToken(request.token());
        PendingRegistration pending = pendingRegistrationRepository.findByTokenHash(tokenHash)
                .orElseThrow(InvalidVerificationTokenException::new);

        try {
            pendingRegistrationRepository.delete(pending);
            pendingRegistrationRepository.flush();
        } catch (OptimisticLockingFailureException _) {
            throw new InvalidVerificationTokenException();
        }

        if (pending.getExpiresAt().isBefore(Instant.now())) {
            throw new InvalidVerificationTokenException();
        }

        boolean accountCreated = false;
        if (!accountRepository.existsByEmail(pending.getEmail())) {
            Account account = Account.builder()
                    .email(pending.getEmail())
                    .srpSalt(pending.getSrpSalt())
                    .srpVerifier(pending.getSrpVerifier())
                    .build();
            try {
                accountRepository.saveAndFlush(account);
                accountCreated = true;
            } catch (DataIntegrityViolationException _) { }
        }

        return new VerifyEmailResponse(accountCreated);
    }

    @Transactional
    @Scheduled(fixedDelayString = "${spm.mail.delete-expired-tokens-delay}")
    protected void deleteExpiredTokens() {
        pendingRegistrationRepository.deleteAllByExpiresAtBefore(Instant.now());
    }
}
