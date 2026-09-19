package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import org.springframework.stereotype.Component;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorType;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class TotpTwoFactorMethod implements TwoFactorMethod {

    private final TotpCodeService totpCodeService;
    private final TotpSecretProtectorService totpSecretProtector;
    private final LocalizationService ls;

    @Override
    public TwoFactorType type() {
        return TwoFactorType.TOTP;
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

        boolean matches = totpCodeService.verify(secret, code);

        return matches ? TwoFactorVerificationResult.MATCHED : TwoFactorVerificationResult.MISMATCH;
    }

    @Override
    public void disable(Account account) {
        account.setEncryptedTotpSecret(null);
    }

    @Override
    public String getDisabledMessage() {
        return ls.t("error.twoFactor.totp.notEnabled");
    }

    @Override
    public String getCodeReusedMessage() {
        return null;
    }

    @Override
    public String getCodeMismatchMessage() {
        return ls.t("error.twoFactor.totp.code.mismatch");
    }
}
