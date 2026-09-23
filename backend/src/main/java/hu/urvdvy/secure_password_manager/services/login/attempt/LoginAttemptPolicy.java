package hu.urvdvy.secure_password_manager.services.login.attempt;

import java.time.Duration;

public record LoginAttemptPolicy(

        Duration window,
        int maxAttempts
) {
    public LoginAttemptPolicy {
        if (window == null || window.isZero() || window.isNegative()) {
            throw new IllegalArgumentException("The login attempt window must be positive.");
        }
        if (maxAttempts < 1) {
            throw new IllegalArgumentException(
                    "The login attempt limit must be at least one but was " + maxAttempts + ".");
        }
    }
}
