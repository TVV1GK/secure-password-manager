package hu.urvdvy.secure_password_manager.services.twofactor;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptPolicy;
import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptProperties;
import hu.urvdvy.secure_password_manager.configurations.scheduling.Scheduling;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorFailedAttempt;
import hu.urvdvy.secure_password_manager.exceptions.TwoFactorAttemptException;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorFailedAttemptRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class TwoFactorAttemptServiceImpl implements TwoFactorAttemptService, Scheduling {

    private final TwoFactorFailedAttemptRepository twoFactorFailedAttemptRepository;
    private final TwoFactorAttemptProperties twoFactorAttemptProperties;
    private final LocalizationService ls;

    @Override
    @Transactional
    public int requireTriesLeft(Account account, TwoFactorType type) {
        TwoFactorAttemptPolicy policy = policyFor(type);
        Instant now = Instant.now();
        TwoFactorAttemptState state = stateOf(account, type, policy, now);

        rejectWhenLocked(policy, state, now, true);

        return state.triesLeft(policy);
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW, noRollbackFor = NoRollbackTwoFactorAttemptException.class)
    public void registerFailure(Account account, TwoFactorType type) {
        TwoFactorAttemptPolicy policy = policyFor(type);
        Instant now = Instant.now();
        TwoFactorAttemptState state = stateOf(account, type, policy, now);

        rejectWhenLocked(policy, state, now, true);

        TwoFactorFailedAttempt failedAttempt = TwoFactorFailedAttempt.builder()
                .account(account)
                .type(type)
                .build();
        twoFactorFailedAttemptRepository.save(failedAttempt);

        TwoFactorAttemptState updated = state.withFailure(now);
        rejectWhenLocked(policy, updated, now, false);
    }

    @Override
    @Transactional
    public void reset(Account account, TwoFactorType type) {
        twoFactorFailedAttemptRepository.deleteAllByAccountAndType(account, type);
    }

    @Override
    @Transactional
    public void resetAll(Account account) {
        twoFactorFailedAttemptRepository.deleteAllByAccount(account);
    }

    @Override
    @Transactional
    public void scheduledTask() {
        TwoFactorType[] types = TwoFactorType.values();
        for (TwoFactorType type : types) {
            TwoFactorAttemptPolicy policy = policyFor(type);
            Instant beforeWindow = Instant.now().minus(policy.window());
            twoFactorFailedAttemptRepository.deleteAllByTypeAndCreatedAtBefore(type, beforeWindow);
        }
    }

    @Override
    public Duration interval() {
        return twoFactorAttemptProperties.cleanupInterval();
    }

    private void rejectWhenLocked(TwoFactorAttemptPolicy policy, TwoFactorAttemptState state, Instant now,
            boolean shouldRollback) {
        Duration remaining = state.cooldownRemaining(policy, now);
        if (!remaining.isZero()) {
            int remainingSeconds = remaining.toSecondsPart();
            int remainingMinutes = remaining.toMinutesPart();
            int remainingHours = remaining.toHoursPart();

            StringBuilder sb = new StringBuilder();
            if (remainingHours > 0) {
                String hoursText = remainingHours == 1 ? ls.t("time.hour") : ls.t("time.hours");
                sb.append(remainingHours).append(" ").append(hoursText);
            }
            if (remainingMinutes > 0) {
                sb.append(remainingHours > 0 ? " " : "");
                String minutesText = remainingMinutes == 1 ? ls.t("time.minute") : ls.t("time.minutes");
                sb.append(remainingMinutes).append(" ").append(minutesText);
            }
            if (remainingHours == 0 && remainingSeconds > 0) {
                sb.append(remainingMinutes > 0 ? " " : "");
                String secondsText = remainingSeconds == 1 ? ls.t("time.second") : ls.t("time.seconds");
                sb.append(remainingSeconds).append(" ").append(secondsText);
            }

            if (shouldRollback) {
                throw new TwoFactorAttemptException(
                        HttpStatus.TOO_MANY_REQUESTS,
                        ls.t("error.twoFactor.cooldown", sb.toString()),
                        0,
                        remaining);
            } else {
                throw new NoRollbackTwoFactorAttemptException(
                        HttpStatus.TOO_MANY_REQUESTS,
                        ls.t("error.twoFactor.cooldown", sb.toString()),
                        0,
                        remaining);
            }
        }
    }

    private TwoFactorAttemptState stateOf(Account account, TwoFactorType type, TwoFactorAttemptPolicy policy,
            Instant now) {
        List<TwoFactorFailedAttempt> attemptsInWindow = twoFactorFailedAttemptRepository
                .findAllByAccountAndTypeAndCreatedAtAfterOrderByCreatedAtAsc(account, type, now.minus(policy.window()));

        if (attemptsInWindow.isEmpty()) {
            return TwoFactorAttemptState.EMPTY;
        }

        return new TwoFactorAttemptState(attemptsInWindow.size(), attemptsInWindow.get(0).getCreatedAt());
    }

    private TwoFactorAttemptPolicy policyFor(TwoFactorType type) {
        return switch (type) {
            case TOTP -> twoFactorAttemptProperties.totp().attempts();
            case RECOVERY_CODE -> twoFactorAttemptProperties.recovery().attempts();
        };
    }

    private class NoRollbackTwoFactorAttemptException extends TwoFactorAttemptException {
        public NoRollbackTwoFactorAttemptException(
                HttpStatus status, String reason, int triesLeft, Duration retryAfter) {
            super(status, reason, triesLeft, retryAfter);
        }
    }
}
