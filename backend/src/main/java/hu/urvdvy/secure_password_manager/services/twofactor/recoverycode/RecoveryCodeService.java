package hu.urvdvy.secure_password_manager.services.twofactor.recoverycode;

import java.util.List;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;

public interface RecoveryCodeService {

    List<String> generate(Account account);

    List<String> regenerate(Account account);

    TwoFactorVerificationResult redeem(Account account, String code);

    long countRemaining(Account account);

    boolean hasRecoveryCodes(Account account);

    void deleteAll(Account account);
}
