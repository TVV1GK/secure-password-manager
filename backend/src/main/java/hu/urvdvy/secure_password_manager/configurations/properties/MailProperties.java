package hu.urvdvy.secure_password_manager.configurations.properties;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "spm.mail")
public record MailProperties(

        boolean enabled,
        String from
) {
    public MailProperties {
        from = trimToNull(from);

        if (enabled && from == null) {
            throw new IllegalArgumentException(
                    "The sender address of emails must be set when mailing is enabled.");
        }
    }
}
