package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.2fa.totp")
public record TotpProperties(

        String issuer,
        TwoFactorProperties.Attempts attempts
) {
    public TotpProperties {
        issuer = trimToNull(issuer);
        if (issuer == null) {
            throw new IllegalArgumentException("The TOTP issuer must not be empty.");
        }
        if (attempts == null) {
            throw new IllegalArgumentException(
                    "The attempt policy of the TOTP two-factor authentication method must be configured.");
        }
    }
}
