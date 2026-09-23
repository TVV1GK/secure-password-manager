package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

import hu.urvdvy.secure_password_manager.services.login.attempt.LoginAttemptPolicy;

@ConfigurationProperties(prefix = "spm.login")
public record LoginProperties(

        Duration timeout,
        Attempts attempts,
        Duration attemptsCleanupInterval
) {
    public LoginProperties {
        timeout = requirePositive(timeout, "login timeout");
        if (attempts == null) {
            throw new IllegalArgumentException("The login attempt policy must be configured.");
        }
        attemptsCleanupInterval = requirePositive(attemptsCleanupInterval, "login attempt cleanup interval");
    }

    private static Duration requirePositive(Duration duration, String name) {
        if (duration == null || duration.isZero() || duration.isNegative()) {
            throw new IllegalArgumentException("The " + name + " must be positive.");
        }
        return duration;
    }

    public record Attempts(

            Duration window,
            int maxAttempts
    ) {
        public Attempts {
            if (window == null || window.isZero() || window.isNegative()) {
                throw new IllegalArgumentException("The login attempt window must be positive.");
            }
            if (maxAttempts < 1) {
                throw new IllegalArgumentException(
                        "The login attempt limit must be at least one but was " + maxAttempts + ".");
            }
        }

        public LoginAttemptPolicy toPolicy() {
            return new LoginAttemptPolicy(window, maxAttempts);
        }
    }
}
