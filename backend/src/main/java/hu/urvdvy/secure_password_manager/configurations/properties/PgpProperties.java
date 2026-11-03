package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.pgp")
public record PgpProperties(

        String secretKeyFilePath,
        String secretKeyPassphrase
) {
    public PgpProperties {
        secretKeyFilePath = trimToNull(secretKeyFilePath);

        if (secretKeyFilePath == null) {
            throw new IllegalArgumentException("The PGP secret key file path must not be empty.");
        }
        if (secretKeyPassphrase == null) {
            throw new IllegalArgumentException("The PGP secret key passphrase must not be empty.");
        }
    }
}
