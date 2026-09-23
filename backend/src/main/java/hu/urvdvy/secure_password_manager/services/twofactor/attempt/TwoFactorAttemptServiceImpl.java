package hu.urvdvy.secure_password_manager.services.twofactor.attempt;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorProperties;
import hu.urvdvy.secure_password_manager.configurations.scheduling.Scheduling;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorFailedAttempt;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorFailedAttemptRepository;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethodRegistry;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class TwoFactorAttemptServiceImpl implements TwoFactorAttemptService, Scheduling {

    private final TwoFactorFailedAttemptRepository twoFactorFailedAttemptRepository;
    private final TwoFactorProperties twoFactorAttemptProperties;
    private final TwoFactorMethodRegistry twoFactorMethodRegistry;

    @Override
    @Transactional
    public TwoFactorAttemptState getStateOf(Account account, String method, TwoFactorAttemptPolicy policy) {
        Objects.requireNonNull(account, "Account must not be null");
        Objects.requireNonNull(method, "Method must not be null");
        Objects.requireNonNull(policy, "Policy must not be null");

        List<TwoFactorFailedAttempt> attemptsInWindow = twoFactorFailedAttemptRepository
                .findAllByAccountAndMethodAndCreatedAtAfterOrderByCreatedAtAsc(account, method,
                        Instant.now().minus(policy.window()));

        if (attemptsInWindow.isEmpty()) {
            return TwoFactorAttemptState.EMPTY;
        }

        return new TwoFactorAttemptState(attemptsInWindow.size(), attemptsInWindow.get(0).getCreatedAt());
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public TwoFactorAttemptState registerFailure(Account account, String method, TwoFactorAttemptPolicy policy) {
        Objects.requireNonNull(account, "Account must not be null");
        Objects.requireNonNull(method, "Method must not be null");
        Objects.requireNonNull(policy, "Policy must not be null");

        TwoFactorFailedAttempt failedAttempt = TwoFactorFailedAttempt.builder()
                .account(account)
                .method(method)
                .build();
        twoFactorFailedAttemptRepository.save(failedAttempt);
        return getStateOf(account, method, policy);
    }

    @Override
    @Transactional
    public void reset(Account account, String method) {
        Objects.requireNonNull(account, "Account must not be null");
        Objects.requireNonNull(method, "Method must not be null");

        twoFactorFailedAttemptRepository.deleteAllByAccountAndMethod(account, method);
    }

    @Override
    @Transactional
    public void scheduledTask() {
        for (TwoFactorMethod method : twoFactorMethodRegistry.all()) {
            if (method.getAttemptPolicy() != null) {
                twoFactorFailedAttemptRepository.deleteAllByMethodAndCreatedAtBefore(
                        method.getMethodName(), Instant.now().minus(method.getAttemptPolicy().window()));
            }
        }
    }

    @Override
    public Duration interval() {
        return twoFactorAttemptProperties.cleanupInterval();
    }
}
