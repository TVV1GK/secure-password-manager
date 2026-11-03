package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.isBlank;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.security")
public record SecurityProperties(

        String fakeSaltSecretKey,
        String secretHashKey,
        String secretEncryptionKey
) {
    public SecurityProperties {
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
