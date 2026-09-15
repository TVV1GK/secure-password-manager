package hu.urvdvy.secure_password_manager.services.twofactor.recoverycode;

import org.springframework.stereotype.Component;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorType;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class RecoveryCodeTwoFactorMethod implements TwoFactorMethod {

    private final RecoveryCodeService recoveryCodeService;

    @Override
    public TwoFactorType type() {
        return TwoFactorType.RECOVERY_CODE;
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
    public void disable(Account account) {
        recoveryCodeService.deleteAll(account);
    }
}
