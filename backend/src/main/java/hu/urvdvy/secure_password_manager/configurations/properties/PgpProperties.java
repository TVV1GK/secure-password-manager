package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.isBlank;
import static org.apache.commons.lang3.StringUtils.trimToNull;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.pgp")
public record PgpProperties(

        String signingKeyFile,
        String signingKeyPassphrase
) {
    public PgpProperties {
        signingKeyFile = trimToNull(signingKeyFile);

        if (signingKeyFile == null) {
            throw new IllegalArgumentException("The PGP signing key file path must not be empty.");
        }
        if (isBlank(signingKeyPassphrase)) {
            throw new IllegalArgumentException("The PGP signing key passphrase must not be empty.");
        }
    }
}
