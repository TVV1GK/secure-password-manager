package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptPolicy;

@ConfigurationProperties(prefix = "spm.2fa")
public record TwoFactorProperties(

        Duration cleanupInterval
) {
    public TwoFactorProperties {
        if (cleanupInterval == null || cleanupInterval.isZero() || cleanupInterval.isNegative()) {
            throw new IllegalArgumentException("The cleanup interval must be positive.");
        }
    }

    public record Attempts(

            Duration window,
            int maxAttempts
    ) {
        public Attempts {
            if (window == null || window.isZero() || window.isNegative()) {
                throw new IllegalArgumentException("The two-factor attempt window must be positive.");
            }
            if (maxAttempts < 1) {
                throw new IllegalArgumentException(
                        "The two-factor attempt limit must be at least one but was " + maxAttempts + ".");
            }
        }

        public TwoFactorAttemptPolicy toPolicy() {
            return new TwoFactorAttemptPolicy(window, maxAttempts);
        }
    }
}
