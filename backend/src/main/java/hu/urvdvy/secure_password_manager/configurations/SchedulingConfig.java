package hu.urvdvy.secure_password_manager.configurations;

import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.SchedulingConfigurer;
import org.springframework.scheduling.config.ScheduledTaskRegistrar;

import hu.urvdvy.secure_password_manager.configurations.properties.EmailVerificationProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptProperties;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptService;
import lombok.RequiredArgsConstructor;

@Configuration
@ConditionalOnBooleanProperty(name = "spm.scheduling.enabled")
@EnableScheduling
@RequiredArgsConstructor
public class SchedulingConfig implements SchedulingConfigurer {

    private final EmailVerificationService emailVerificationService;
    private final TwoFactorAttemptService twoFactorAttemptService;
    private final EmailVerificationProperties emailVerificationProperties;
    private final TwoFactorAttemptProperties twoFactorAttemptProperties;

    @Override
    public void configureTasks(ScheduledTaskRegistrar taskRegistrar) {
        taskRegistrar.addFixedDelayTask(
                emailVerificationService::deleteExpiredTokensAndCodes,
                emailVerificationProperties.cleanupInterval());
        taskRegistrar.addFixedDelayTask(
                twoFactorAttemptService::deleteExpiredFailedAttempts,
                twoFactorAttemptProperties.cleanupInterval());
    }
}
