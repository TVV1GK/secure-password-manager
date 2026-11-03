package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;

public interface TotpCodeService {

    public static final int TIME_STEP = 30;
    public static final int DIGITS = 6;
    public static final int WINDOW = 1;
    public static final int SECRET_BYTES = 20;

    TotpEnrollment generateEnrollment(String email);

    TwoFactorVerificationResult verify(Account account, String secret, String code);
}
