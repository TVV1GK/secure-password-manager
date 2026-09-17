package hu.urvdvy.secure_password_manager.configurations.properties;

import java.time.Duration;

import static org.apache.commons.lang3.StringUtils.isBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.security")
public record SecurityProperties(

        Duration loginTimeout,
        String fakeSaltSecretKey,
        String secretHashKey,
        String secretEncryptionKey
) {
    public SecurityProperties {
        if (loginTimeout == null || loginTimeout.isZero() || loginTimeout.isNegative()) {
            throw new IllegalArgumentException("The login timeout must be positive.");
        }
        requireSecret(fakeSaltSecretKey, "fake salt secret key");
        requireSecret(secretHashKey, "secret hash key");
        requireSecret(secretEncryptionKey, "secret encryption key");
    }

    private static void requireSecret(String secret, String name) {
        if (isBlank(secret)) {
            throw new IllegalArgumentException("The " + name + " must not be empty.");
        }
    }
}
