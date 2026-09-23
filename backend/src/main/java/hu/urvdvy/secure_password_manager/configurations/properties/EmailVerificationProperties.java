package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.email-verification")
public record EmailVerificationProperties(

        Duration tokenTtl,
        int tokenMaxAttempts,
        Duration codeTtl,
        Duration codeCooldown,
        Duration cleanupInterval
) {
    public EmailVerificationProperties {
        tokenTtl = requirePositive(tokenTtl, "email verification token time-to-live");
        if (tokenMaxAttempts < 1) {
            throw new IllegalArgumentException(
                    "The email verification token attempt limit must be at least one but was "
                            + tokenMaxAttempts + ".");
        }
        codeTtl = requirePositive(codeTtl, "email verification code time-to-live");
        codeCooldown = requirePositive(codeCooldown, "email verification code cooldown");
        cleanupInterval = requirePositive(cleanupInterval, "email verification cleanup interval");
    }

    private static Duration requirePositive(Duration duration, String name) {
        if (duration == null || duration.isZero() || duration.isNegative()) {
            throw new IllegalArgumentException("The " + name + " must be positive.");
        }
        return duration;
    }
}
