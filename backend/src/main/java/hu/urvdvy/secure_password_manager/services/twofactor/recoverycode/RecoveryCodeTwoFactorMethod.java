package hu.urvdvy.secure_password_manager.services.twofactor.recoverycode;

import org.springframework.stereotype.Component;

import hu.urvdvy.secure_password_manager.configurations.properties.RecoveryCodeProperties;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethodRegistry;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptPolicy;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class RecoveryCodeTwoFactorMethod implements TwoFactorMethod {

    public static final String METHOD_NAME = TwoFactorMethodRegistry.RECOVERY_CODE_METHOD_NAME;

    private final RecoveryCodeService recoveryCodeService;
    private final RecoveryCodeProperties recoveryCodeProperties;
    private final LocalizationService ls;

    @Override
    public String getMethodName() {
        return METHOD_NAME;
    }

    @Override
    public boolean isEnabled(Account account) {
        return recoveryCodeService.countRemaining(account) > 0;
    }

    @Override
    public TwoFactorVerificationResult verify(Account account, String code) {
        return recoveryCodeService.redeem(account, code);
    }

    @Override
    public boolean canBeDisabled() {
        return false;
    }

    @Override
    public void disable(Account account) {
        recoveryCodeService.deleteAll(account);
    }

    @Override
    public String getDisabledMessage() {
        return ls.t("error.twoFactor.recoveryCode.noCodeRemaining");
    }

    @Override
    public String getCodeReusedMessage() {
        return ls.t("error.twoFactor.recoveryCode.code.alreadyUsed");
    }

    @Override
    public String getCodeMismatchMessage() {
        return ls.t("error.twoFactor.recoveryCode.code.noMatch");
    }

    @Override
    public TwoFactorAttemptPolicy getAttemptPolicy() {
        return recoveryCodeProperties.attempts().toPolicy();
    }
}
