package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import hu.urvdvy.secure_password_manager.entities.Account;

public interface TotpUsedTimeStepService {

    boolean claim(Account account, long timeStep);

    void deleteAllByAccount(Account account);
}
