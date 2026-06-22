package hu.urvdvy.secure_password_manager.services.registration;

import hu.urvdvy.secure_password_manager.entities.PendingRegistration;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.repositories.PendingRegistrationRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
@RequiredArgsConstructor
public class RegistrationServiceImpl implements RegistrationService {

    private final PendingRegistrationRepository pendingRegistrationRepository;
    private final AccountRepository accountRepository;

    @Transactional
    public void register(String email, String salt, String verifier) {
        String normalizedEmail = normalizeEmail(email);

        pendingRegistrationRepository.deleteByEmail(normalizedEmail);

        PendingRegistration pending = PendingRegistration.builder()
                .email(normalizedEmail)
                .srpSalt(salt)
                .srpVerifier(verifier)
                .build();
        pendingRegistrationRepository.save(pending);
    }

    private String normalizeEmail(String email) {
        return email.trim().toLowerCase();
    }
}
