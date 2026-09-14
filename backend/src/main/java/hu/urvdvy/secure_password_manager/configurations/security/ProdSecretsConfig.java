package hu.urvdvy.secure_password_manager.configurations.security;

import java.util.List;

import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;

@Configuration
@Profile("prod")
public class ProdSecretsConfig {

    private static final List<String> REQUIRED_SECRETS = List.of(
            "spm.pgp.signing-key-passphrase",
            "spm.security.fake-salt-secret-key",
            "spm.security.secret-hash-key",
            "spring.security.user.password");

    public ProdSecretsConfig(Environment environment) {
        List<String> emptySecrets = REQUIRED_SECRETS.stream()
                .filter(secret -> !isSet(environment, secret))
                .toList();

        if (!emptySecrets.isEmpty()) {
            throw new SecurityException(
                    "The following properties must be set to a non-empty value in the prod profile: "
                            + String.join(", ", emptySecrets) + ".");
        }

        List<String> shortSecrets = REQUIRED_SECRETS.stream()
                .filter(secret -> environment.getProperty(secret).length() < 32)
                .toList();

        if (!shortSecrets.isEmpty()) {
            throw new SecurityException(
                    "The following properties must be set to a value of at least 32 characters in the prod profile: "
                            + String.join(", ", shortSecrets) + ".");
        }
    }

    private static boolean isSet(Environment environment, String name) {
        try {
            return StringUtils.hasText(environment.getProperty(name));
        } catch (IllegalArgumentException _) {
            return false;
        }
    }
}
