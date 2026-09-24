package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.2fa.totp.used-time-step")
public record TotpUsedTimeStepProperties(

        Duration cleanupInterval
) {
    public TotpUsedTimeStepProperties {
        if (cleanupInterval == null || cleanupInterval.isZero() || cleanupInterval.isNegative()) {
            throw new IllegalArgumentException("The cleanup interval must be positive.");
        }
    }
}
