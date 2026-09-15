package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

public record TwoFactorAttemptPolicy(

        Duration window,
        int maxAttempts
) {
    public TwoFactorAttemptPolicy {
        if (window == null || window.isZero() || window.isNegative()) {
            throw new IllegalArgumentException("The two-factor attempt window must be positive.");
        }
        if (maxAttempts < 1) {
            throw new IllegalArgumentException(
                    "The two-factor attempt limit must be at least one but was " + maxAttempts + ".");
        }
    }

    public Duration cooldown(int failedAttempts) {
        return window.multipliedBy(failedAttempts);
    }
}
