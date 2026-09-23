package hu.urvdvy.secure_password_manager.services.login.attempt;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.properties.LoginProperties;
import hu.urvdvy.secure_password_manager.configurations.scheduling.Scheduling;
import hu.urvdvy.secure_password_manager.entities.LoginAttempt;
import hu.urvdvy.secure_password_manager.repositories.LoginAttemptRepository;

@Service
public class LoginAttemptServiceImpl implements LoginAttemptService, Scheduling {

    private final LoginAttemptRepository loginAttemptRepository;
    private final LoginAttemptPolicy policy;
    private final Duration cleanupInterval;

    public LoginAttemptServiceImpl(
            LoginAttemptRepository loginAttemptRepository,
            LoginProperties loginProperties) {
        this.loginAttemptRepository = loginAttemptRepository;
        this.policy = loginProperties.attempts().toPolicy();
        this.cleanupInterval = loginProperties.attemptsCleanupInterval();
    }

    @Override
    @Transactional
    public LoginAttemptState getStateOf(String email) {
        Objects.requireNonNull(email, "Email must not be null");
        Objects.requireNonNull(policy, "Policy must not be null");

        Instant now = Instant.now();
        List<LoginAttempt> attemptsInWindow = loginAttemptRepository
                .findAllByEmailAndCreatedAtAfterOrderByCreatedAtAsc(normalize(email),
                        now.minus(policy.window()));

        if (attemptsInWindow.isEmpty()) {
            return new LoginAttemptState(null, policy.maxAttempts());
        }

        int failedAttempts = attemptsInWindow.size();
        Instant earliestAttemptAt = attemptsInWindow.get(0).getCreatedAt();

        return new LoginAttemptState(
                cooldownRemaining(failedAttempts, earliestAttemptAt, now),
                triesLeft(failedAttempts));
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public LoginAttemptState registerFailure(String email) {
        Objects.requireNonNull(email, "Email must not be null");
        Objects.requireNonNull(policy, "Policy must not be null");

        LoginAttempt failedAttempt = LoginAttempt.builder()
                .email(normalize(email))
                .build();
        loginAttemptRepository.save(failedAttempt);
        return getStateOf(email);
    }

    @Override
    @Transactional
    public void reset(String email) {
        Objects.requireNonNull(email, "Email must not be null");

        loginAttemptRepository.deleteAllByEmail(normalize(email));
    }

    @Override
    @Transactional
    public void scheduledTask() {
        loginAttemptRepository.deleteAllByCreatedAtBefore(Instant.now().minus(policy.window()));
    }

    @Override
    public Duration interval() {
        return cleanupInterval;
    }

    private Duration cooldownRemaining(int failedAttempts, Instant earliestAttemptAt, Instant now) {
        if (failedAttempts < policy.maxAttempts()) {
            return null;
        }

        Duration remaining = Duration.between(now, earliestAttemptAt.plus(policy.window()));
        return remaining.isNegative() ? Duration.ZERO : remaining;
    }

    private int triesLeft(int failedAttempts) {
        return Math.max(0, policy.maxAttempts() - failedAttempts);
    }

    private static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
