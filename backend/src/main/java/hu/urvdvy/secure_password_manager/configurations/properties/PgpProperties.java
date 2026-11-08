package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.pgp")
public record PgpProperties(

        String secretKeyFilePath,
        String secretKeyBase64,
        String secretKeyPassphrase
) {
    public PgpProperties {
        secretKeyFilePath = trimToNull(secretKeyFilePath);
        secretKeyBase64 = trimToNull(secretKeyBase64);

        if (secretKeyFilePath == null && secretKeyBase64 == null) {
            throw new IllegalArgumentException(
                    "Either the PGP secret key file path or the Base64-encoded PGP secret key must be set.");
        }
        if (secretKeyFilePath != null && secretKeyBase64 != null) {
            throw new IllegalArgumentException(
                    "Only one of the PGP secret key file path and the Base64-encoded PGP secret key may be set.");
        }
        if (secretKeyPassphrase == null) {
            throw new IllegalArgumentException("The PGP secret key passphrase must not be empty.");
        }
    }
}
