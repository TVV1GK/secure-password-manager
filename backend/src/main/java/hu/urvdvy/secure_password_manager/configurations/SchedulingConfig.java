package hu.urvdvy.secure_password_manager.configurations;

import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.SchedulingConfigurer;
import org.springframework.scheduling.config.ScheduledTaskRegistrar;

import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.VerificationProperties;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptService;
import hu.urvdvy.secure_password_manager.services.verification.VerificationTokenService;
import hu.urvdvy.secure_password_manager.services.verification.email.code.EmailVerificationCodeService;
import lombok.RequiredArgsConstructor;

@Configuration
@ConditionalOnBooleanProperty(name = "spm.scheduling.enabled")
@EnableScheduling
@RequiredArgsConstructor
public class SchedulingConfig implements SchedulingConfigurer {

    private final VerificationTokenService verificationTokenService;
    private final EmailVerificationCodeService emailVerificationCodeService;
    private final TwoFactorAttemptService twoFactorAttemptService;
    private final VerificationProperties verificationProperties;
    private final TwoFactorAttemptProperties twoFactorAttemptProperties;

    @Override
    public void configureTasks(ScheduledTaskRegistrar taskRegistrar) {
        taskRegistrar.addFixedDelayTask(
                verificationTokenService::deleteExpiredTokens,
                verificationProperties.cleanupInterval());
        taskRegistrar.addFixedDelayTask(
                emailVerificationCodeService::deleteExpiredCodes,
                verificationProperties.cleanupInterval());
        taskRegistrar.addFixedDelayTask(
                twoFactorAttemptService::deleteExpiredFailedAttempts,
                twoFactorAttemptProperties.cleanupInterval());
    }
}
