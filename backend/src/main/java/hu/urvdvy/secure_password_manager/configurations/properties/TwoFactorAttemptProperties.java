package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.2fa")
public record TwoFactorAttemptProperties(

        Attempts totp,
        Attempts recovery,
        Duration cleanupInterval
) {
    public TwoFactorAttemptProperties {
        requireConfigured(totp, "TOTP");
        requireConfigured(recovery, "recovery code");

        if (cleanupInterval == null || cleanupInterval.isZero() || cleanupInterval.isNegative()) {
            throw new IllegalArgumentException("The failed attempt cleanup interval must be positive.");
        }
    }

    private static void requireConfigured(Attempts type, String name) {
        if (type == null || type.attempts() == null) {
            throw new IllegalArgumentException(
                    "The attempt policy of the " + name + " two-factor type must be configured.");
        }
    }

    public record Attempts(

            TwoFactorAttemptPolicy attempts
    ) {
    }
}
