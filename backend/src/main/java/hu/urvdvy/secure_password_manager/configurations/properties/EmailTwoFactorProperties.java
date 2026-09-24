package hu.urvdvy.secure_password_manager.configurations.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.2fa.email")
public record EmailTwoFactorProperties(

        TwoFactorProperties.Attempts attempts
) {
    public EmailTwoFactorProperties {
        if (attempts == null) {
            throw new IllegalArgumentException(
                    "The attempt policy of the email two-factor authentication method must be configured.");
        }
    }
}
