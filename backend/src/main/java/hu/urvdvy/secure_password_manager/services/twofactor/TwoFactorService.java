package hu.urvdvy.secure_password_manager.services.twofactor;

import java.util.List;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;

public interface TwoFactorService {

    TwoFactorSettingsResponse settings(Account account);

    List<String> getRecoveryCodes(Account account);

    void verifyPendingLogin(TwoFactorType type, String code);

    TwoFactorRecoveryCodesResponse regenerateRecoveryCodes();

    void disableAll();
}
