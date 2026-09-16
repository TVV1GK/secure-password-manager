package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.verification")
public record VerificationProperties(

        Duration tokenTtl,
        Duration codeTtl,
        Duration codeCooldown,
        Duration cleanupInterval
) {
    public VerificationProperties {
        tokenTtl = requirePositive(tokenTtl, "human verification token time-to-live");
        codeTtl = requirePositive(codeTtl, "email verification code time-to-live");
        codeCooldown = requirePositive(codeCooldown, "email verification code cooldown");
        cleanupInterval = requirePositive(cleanupInterval, "expired verification cleanup interval");
    }

    private static Duration requirePositive(Duration duration, String name) {
        if (duration == null || duration.isZero() || duration.isNegative()) {
            throw new IllegalArgumentException("The " + name + " must be positive.");
        }
        return duration;
    }
}
