package hu.urvdvy.secure_password_manager.configurations.properties;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties({
        TotpProperties.class,
        TwoFactorAttemptProperties.class
})
public class PropertiesConfig {
}
