package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.2fa.totp")
public record TotpProperties(

        String issuer,
        int timeStep,
        int digits,
        int window
) {
    public TotpProperties {
        issuer = trimToNull(issuer);
        if (issuer == null) {
            throw new IllegalArgumentException("The TOTP issuer must not empty.");
        }
        if (timeStep <= 0) {
            throw new IllegalArgumentException("The TOTP time step must be positive but was " + timeStep + ".");
        }
        if (digits < 6 || digits > 8) {
            throw new IllegalArgumentException("The TOTP code length must be between 6 and 8 but was " + digits + ".");
        }
        if (window < 0) {
            throw new IllegalArgumentException("The TOTP time window must not be negative but was " + window + ".");
        }
    }
}
