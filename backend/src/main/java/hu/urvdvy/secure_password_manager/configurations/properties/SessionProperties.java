package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.session")
public record SessionProperties (

        Duration loginTimeout
) {
    public SessionProperties {
        if (loginTimeout == null || loginTimeout.isZero() || loginTimeout.isNegative()) {
            throw new IllegalArgumentException("The login timeout must be positive.");
        }
    }
}
