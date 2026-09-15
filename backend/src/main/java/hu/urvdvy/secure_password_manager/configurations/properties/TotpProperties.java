package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.trimToNull;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.2fa.totp")
public record TotpProperties(

        String issuer
) {
    public TotpProperties {
        issuer = trimToNull(issuer);
        if (issuer == null) {
            throw new IllegalArgumentException("The TOTP issuer must not empty.");
        }
    }
}
