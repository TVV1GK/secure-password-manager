package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import org.springframework.stereotype.Component;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorType;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class TotpTwoFactorMethod implements TwoFactorMethod {

    private final TotpCodeService totpCodeService;

    @Override
    public TwoFactorType type() {
        return TwoFactorType.TOTP;
    }

    @Override
    public boolean isEnabled(Account account) {
        return account.getTotpSecret() != null;
    }

    @Override
    public TwoFactorVerificationResult verify(Account account, String code) {
        boolean matches = totpCodeService.verify(account.getTotpSecret(), code);

        return matches ? TwoFactorVerificationResult.MATCHED : TwoFactorVerificationResult.MISMATCH;
    }

    @Override
    public void disable(Account account) {
        account.setTotpSecret(null);
    }
}
