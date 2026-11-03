package hu.urvdvy.secure_password_manager.services.twofactor.recoverycode;

import java.util.List;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;

public interface RecoveryCodeService {

    public static final int RECOVERY_CODE_COUNT = 10;
    public static final int RECOVERY_CODE_LENGTH = 8;

    List<String> regenerate(Account account);

    TwoFactorVerificationResult redeem(Account account, String code);

    long countRemaining(Account account);

    void deleteAll(Account account);
}
