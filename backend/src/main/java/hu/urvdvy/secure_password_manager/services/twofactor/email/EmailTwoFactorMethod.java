package hu.urvdvy.secure_password_manager.services.twofactor.email;

import org.springframework.stereotype.Component;

import hu.urvdvy.secure_password_manager.configurations.properties.EmailTwoFactorProperties;
import hu.urvdvy.secure_password_manager.dtos.twofactor.EmailTwoFactorTokenResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationServiceImpl;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptPolicy;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class EmailTwoFactorMethod implements TwoFactorMethod {

    public static final String METHOD_NAME = "EMAIL";

    private final EmailVerificationService emailVerificationService;
    private final EmailTwoFactorProperties emailTwoFactorProperties;
    private final LocalizationService ls;

    @Override
    public String getMethodName() {
        return METHOD_NAME;
    }

    @Override
    public boolean isEnabled(Account account) {
        return emailVerificationService.isEnabled() && isEnrolled(account);
    }

    @Override
    public boolean isEnrolled(Account account) {
        return account.isEmailTwoFactorEnabled();
    }

    @Override
    public TwoFactorVerificationResult verify(Account account, String code) {
        try {
            emailVerificationService.requireConsume(account.getEmail(), EmailVerificationPurpose.TWO_FACTOR);
        } catch (Exception e) {
            return TwoFactorVerificationResult.MISMATCH;
        }
        return TwoFactorVerificationResult.MATCHED;
    }

    @Override
    public void disable(Account account) {
        account.setEmailTwoFactorEnabled(false);
    }

    @Override
    public String getDisabledMessage() {
        return ls.t("error.twoFactor.email.notEnabled");
    }

    @Override
    public String getCodeReusedMessage() {
        return null;
    }

    @Override
    public String getCodeMismatchMessage() {
        return ls.t("error.twoFactor.email.code.mismatch");
    }

    @Override
    public boolean supportsChallenge() {
        return true;
    }

    @Override
    public Object sendChallenge(Account account) {
        EmailVerificationServiceImpl.IssuedToken issuedToken = emailVerificationService.issueToken(
                account.getEmail(), EmailVerificationPurpose.TWO_FACTOR);

        return new EmailTwoFactorTokenResponse(issuedToken.rawToken());
    }

    @Override
    public TwoFactorAttemptPolicy getAttemptPolicy() {
        return emailTwoFactorProperties.attempts().toPolicy();
    }
}
