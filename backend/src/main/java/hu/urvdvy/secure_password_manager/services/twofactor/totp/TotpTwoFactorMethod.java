package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import org.springframework.stereotype.Component;

import hu.urvdvy.secure_password_manager.configurations.properties.TotpProperties;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptPolicy;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class TotpTwoFactorMethod implements TwoFactorMethod {

    public static final String METHOD_NAME = "TOTP";

    private final TotpCodeService totpCodeService;
    private final TotpUsedTimeStepService totpUsedTimeStepService;
    private final TotpSecretProtectorService totpSecretProtector;
    private final TotpProperties totpProperties;
    private final LocalizationService ls;

    @Override
    public String getMethodName() {
        return METHOD_NAME;
    }

    @Override
    public boolean isEnabled(Account account) {
        return account.getEncryptedTotpSecret() != null;
    }

    @Override
    public TwoFactorVerificationResult verify(Account account, String code) {
        String secret = totpSecretProtector.reveal(account, account.getEncryptedTotpSecret());
        if (secret == null) {
            return TwoFactorVerificationResult.MISMATCH;
        }

        return totpCodeService.verify(account, secret, code);
    }

    @Override
    public void disable(Account account) {
        account.setEncryptedTotpSecret(null);
        totpUsedTimeStepService.deleteAllByAccount(account);
    }

    @Override
    public String getDisabledMessage() {
        return ls.t("error.twoFactor.totp.notEnabled");
    }

    @Override
    public String getCodeReusedMessage() {
        return ls.t("error.twoFactor.totp.code.alreadyUsed");
    }

    @Override
    public String getCodeMismatchMessage() {
        return ls.t("error.twoFactor.totp.code.mismatch");
    }

    @Override
    public TwoFactorAttemptPolicy getAttemptPolicy() {
        return totpProperties.attempts().toPolicy();
    }
}
