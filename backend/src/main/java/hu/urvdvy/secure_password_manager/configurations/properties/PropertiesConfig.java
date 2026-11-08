package hu.urvdvy.secure_password_manager.configurations.properties;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties({
        MailProperties.class,
        PgpProperties.class,
        OriginProperties.class,
        SecurityProperties.class,
        TotpProperties.class,
        TotpUsedTimeStepProperties.class,
        TwoFactorProperties.class,
        EmailTwoFactorProperties.class,
        RecoveryCodeProperties.class,
        EmailVerificationProperties.class,
        LoginProperties.class
})
public class PropertiesConfig {
}
