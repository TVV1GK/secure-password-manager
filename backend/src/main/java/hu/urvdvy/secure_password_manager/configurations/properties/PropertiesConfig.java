package hu.urvdvy.secure_password_manager.configurations.properties;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties({
        MailProperties.class,
        PgpProperties.class,
        SecurityProperties.class,
        TotpProperties.class,
        TwoFactorProperties.class,
        RecoveryCodeProperties.class,
        EmailVerificationProperties.class,
        SessionProperties.class
})
public class PropertiesConfig {
}
