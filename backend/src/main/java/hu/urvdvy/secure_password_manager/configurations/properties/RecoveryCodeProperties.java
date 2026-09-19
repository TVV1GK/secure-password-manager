package hu.urvdvy.secure_password_manager.configurations.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.2fa.recovery-code")
public record RecoveryCodeProperties(

        TwoFactorProperties.Attempts attempts
) {
    public RecoveryCodeProperties {
        if (attempts == null) {
            throw new IllegalArgumentException(
                    "The attempt policy of the recovery code two-factor authentication method must be configured.");
        }
    }
}
