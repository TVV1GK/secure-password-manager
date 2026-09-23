package hu.urvdvy.secure_password_manager.services.twofactor.attempt;

import hu.urvdvy.secure_password_manager.entities.Account;

public interface TwoFactorAttemptService {

    TwoFactorAttemptState getStateOf(Account account, String method, TwoFactorAttemptPolicy policy);

    TwoFactorAttemptState registerFailure(Account account, String method, TwoFactorAttemptPolicy policy);

    void reset(Account account, String method);
}
