package hu.urvdvy.secure_password_manager.services.twofactor;

import java.time.Duration;
import java.time.Instant;

import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptPolicy;

public record TwoFactorAttemptState(

        int failedAttempts,
        Instant earliestAttemptAt) {
    public static final TwoFactorAttemptState EMPTY = new TwoFactorAttemptState(0, null);

    public TwoFactorAttemptState {
        if (failedAttempts < 0) {
            throw new IllegalArgumentException(
                    "The number of failed attempts must not be negative but was " + failedAttempts + ".");
        }
        if (failedAttempts == 0 && earliestAttemptAt != null) {
            throw new IllegalArgumentException(
                    "The earliest attempt timestamp must be null when there are no failed attempts.");
        }
        if (failedAttempts > 0 && earliestAttemptAt == null) {
            throw new IllegalArgumentException(
                    "The earliest attempt timestamp is required when there are failed attempts.");
        }
    }

    public Duration cooldownRemaining(TwoFactorAttemptPolicy policy, Instant now) {
        if (failedAttempts < policy.maxAttempts()) {
            return Duration.ZERO;
        }

        Duration remaining = Duration.between(now, earliestAttemptAt.plus(policy.window()));
        return remaining.isNegative() ? Duration.ZERO : remaining;
    }

    public TwoFactorAttemptState withFailure(Instant now) {
        return new TwoFactorAttemptState(failedAttempts + 1, failedAttempts == 0 ? now : earliestAttemptAt);
    }

    public int triesLeft(TwoFactorAttemptPolicy policy) {
        return Math.max(0, policy.maxAttempts() - failedAttempts);
    }
}
