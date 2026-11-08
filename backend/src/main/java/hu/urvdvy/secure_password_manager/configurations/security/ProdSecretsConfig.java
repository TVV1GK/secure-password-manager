package hu.urvdvy.secure_password_manager.configurations.security;

import static org.apache.commons.lang3.StringUtils.isBlank;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.configurations.properties.OriginProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;

@Configuration
@Profile(ProfileValidator.PROFILE_PROD)
public class ProdSecretsConfig {

    private static final int MINIMUM_SECRET_LENGTH = 32;

    private static final List<String> REQUIRED_PREDEFINED_SECRETS = List.of(
            "spring.security.user.password");

    public ProdSecretsConfig(
            Environment environment,
            PgpProperties pgpProperties,
            SecurityProperties securityProperties,
            OriginProperties originProperties) {
        List<RequiredSecret> requiredSecrets = new ArrayList<>(List.of(
                RequiredSecret.of(PgpProperties.class, "secret-key-passphrase",
                        pgpProperties.secretKeyPassphrase()),
                RequiredSecret.of(SecurityProperties.class, "fake-salt-secret-key",
                        securityProperties.fakeSaltSecretKey()),
                RequiredSecret.of(SecurityProperties.class, "secret-hash-key",
                        securityProperties.secretHashKey()),
                RequiredSecret.of(SecurityProperties.class, "secret-encryption-key",
                        securityProperties.secretEncryptionKey()),
                RequiredSecret.of(OriginProperties.class, "secret",
                        originProperties.secret())));
        requiredSecrets.addAll(REQUIRED_PREDEFINED_SECRETS.stream()
                .map(name -> RequiredSecret.named(name, environment.getProperty(name)))
                .toList());

        List<String> emptySecrets = requiredSecrets.stream()
                .filter(secret -> secret.hasBlankValue())
                .map(secret -> secret.name())
                .toList();

        if (!emptySecrets.isEmpty()) {
            throw new SecurityException(
                    "The following properties must be set to a non-empty value in the prod profile: "
                            + String.join(", ", emptySecrets) + ".");
        }

        List<String> shortSecrets = requiredSecrets.stream()
                .filter(secret -> secret.isTooShort())
                .map(secret -> secret.name())
                .toList();

        if (!shortSecrets.isEmpty()) {
            throw new SecurityException(
                    "The following properties must be set to a value of at least " + MINIMUM_SECRET_LENGTH
                            + " characters in the prod profile: " + String.join(", ", shortSecrets) + ".");
        }
    }

    private record RequiredSecret(String name, String value) {

        static RequiredSecret of(Class<?> propertiesType, String accessorName, String value) {
            ConfigurationProperties properties = propertiesType.getAnnotation(ConfigurationProperties.class);
            String prefix = properties == null ? "" : properties.prefix();

            return new RequiredSecret((prefix.isEmpty() ? "" : prefix + ".") + accessorName, value);
        }

        static RequiredSecret named(String name, String value) {
            return new RequiredSecret(name, value);
        }

        boolean hasBlankValue() {
            return isBlank(value);
        }

        boolean isTooShort() {
            return value != null && value.length() < MINIMUM_SECRET_LENGTH;
        }
    }
}
