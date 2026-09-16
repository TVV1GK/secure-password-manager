package hu.urvdvy.secure_password_manager.services.twofactor;

import hu.urvdvy.secure_password_manager.entities.Account;

public interface TwoFactorAttemptService {

    int triesLeft(Account account, TwoFactorType type);

    void registerFailure(Account account, TwoFactorType type);

    void reset(Account account, TwoFactorType type);

    void resetAll(Account account);

    void deleteExpiredFailedAttempts();
}
