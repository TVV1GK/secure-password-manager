package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.origin")
public record OriginProperties(

        String secret
) {
    public OriginProperties {
        secret = trimToNull(secret);
    }

    public boolean enabled() {
        return secret != null;
    }
}
